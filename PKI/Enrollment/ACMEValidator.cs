/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of PKI <https://github.com/OpenChargingCloud/PKI>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Buffers.Text;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace cloud.charging.open.PKI.Enrollment
{

    /// <summary>
    /// What looks at a challenge of ACME (RFC 8555, section 8): http-01 by a
    /// GET of the key authorization from the name, dns-01 by its digest in a
    /// TXT record below it.
    /// </summary>
    /// <remarks>
    /// The answer is never shown to whoever asked, but for whether it was
    /// right: what a server on the other side said is no business of the
    /// client's, which might have pointed the PKI anywhere.
    /// </remarks>
    public sealed class ACMEValidator : IDisposable
    {

        #region Data

        /// <summary>
        /// How much of an answer to http-01 is read at most: a key
        /// authorization is less than a hundred characters.
        /// </summary>
        public const Int32 MaxHTTP01Answer = 8192;

        /// <summary>
        /// How many redirects of http-01 are followed at most (RFC 8555,
        /// section 10.2: "limit the number of redirects").
        /// </summary>
        public const Int32 MaxHTTP01Redirects = 10;

        private readonly HttpClient httpClient;

        #endregion

        #region Properties

        /// <summary>
        /// The TXT records of a name - what dns-01 looks into. Through the name
        /// servers of the node by default; something else on a bench.
        /// </summary>
        public Func<String, CancellationToken, Task<IReadOnlyList<String>>>  LookupTXT  { get; set; }

        /// <summary>
        /// How long a look at a challenge may take.
        /// </summary>
        public TimeSpan                                                       Timeout    { get; set; } = TimeSpan.FromSeconds(15);

        #endregion

        #region Constructor(s)

        /// <summary>
        /// What looks at challenges, asking the given client for TXT records.
        /// </summary>
        public ACMEValidator(DNSClient DNSClient)
        {

            // Redirects are followed here, one by one, as Let's Encrypt
            // follows them: to HTTP on the port of http-01 and to HTTPS on 443
            // alone; the certificate of HTTPS is not looked at, since it is
            // what is to be made. No proxy of the machine is asked: it is the
            // name itself that answers.
            httpClient = new HttpClient(new SocketsHttpHandler {
                                            AllowAutoRedirect          = false,
                                            UseProxy                   = false,
                                            UseCookies                 = false,
                                            ConnectTimeout             = TimeSpan.FromSeconds(10),
                                            // Every name - of the challenge, of a redirect - is
                                            // resolved through the node's DNSClient, never by
                                            // the operating system (T-S5 of the
                                            // PKIConformanceTests): the same name servers dns-01
                                            // asks, and on a bench the bench's.
                                            ConnectCallback            = (context, cancellationToken) => ConnectAsync(DNSClient, context.DnsEndPoint, cancellationToken),
                                            SslOptions                 = { RemoteCertificateValidationCallback = (_, _, _, _) => true }
                                        }) {
                             Timeout = System.Threading.Timeout.InfiniteTimeSpan
                         };

            httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("OpenChargingCloud-PKI-ACME/1.0");

            LookupTXT = async (name, cancellationToken) => {

                // "_acme-challenge" is no host name: its underscore is refused
                // by DomainName, which would end every dns-01 challenge before
                // a question is sent. A service name takes it.
                var info = await DNSClient.Query(DNSServiceName.Parse(name),
                                                 [ DNSResourceRecordTypes.TXT ],
                                                 ForceUpdate:        true,
                                                 CancellationToken:  cancellationToken);

                return [.. info.Answers.OfType<TXT>().Select(txt => String.Concat(txt.Strings))];

            };

        }

        #endregion


        #region (private static) ConnectAsync(DNSClient, EndPoint, CancellationToken)

        /// <summary>
        /// A connection to the host and port: an address as it is, a name by
        /// its AAAA and A records through the DNSClient - each address tried
        /// in turn.
        /// </summary>
        private static async ValueTask<Stream> ConnectAsync(DNSClient          DNSClient,
                                                            DnsEndPoint        EndPoint,
                                                            CancellationToken  CancellationToken)
        {

            var host       = EndPoint.Host.TrimStart('[').TrimEnd(']');
            IPAddress[] addresses;

            if (IPAddress.TryParse(host, out var address))
                addresses = [ address ];

            else
            {

                var info   = await DNSClient.Query(DNSServiceName.Parse(host),
                                                   [ DNSResourceRecordTypes.AAAA, DNSResourceRecordTypes.A ],
                                                   CancellationToken: CancellationToken);

                addresses  = [ .. info.Answers.OfType<AAAA>().Select(aaaa => (IPAddress) aaaa.IPv6Address),
                               .. info.Answers.OfType<A>().   Select(a    => (IPAddress) a.   IPv4Address) ];

                if (addresses.Length == 0)
                    throw new HttpRequestException($"'{host}' has no address (AAAA or A).");

            }

            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };

            try
            {
                await socket.ConnectAsync(addresses, EndPoint.Port, CancellationToken);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }

        }

        #endregion


        #region ValidateAsync(Type, Identifier, Token, KeyAuthorization, HTTP01Port, HTTPSPort = 443, CancellationToken = default)

        /// <summary>
        /// Look at a challenge: null where it was answered as it should be, and
        /// the problem otherwise.
        /// </summary>
        /// <param name="Type">"http-01" or "dns-01".</param>
        /// <param name="Identifier">The name to prove.</param>
        /// <param name="Token">The token of the challenge.</param>
        /// <param name="KeyAuthorization">The token and the thumbprint of the account's key.</param>
        /// <param name="HTTP01Port">Where http-01 asks: port 80 but on a bench.</param>
        /// <param name="HTTPSPort">The port of HTTPS a redirect of http-01 may lead to: 443 but on a bench.</param>
        /// <param name="CancellationToken">To give up.</param>
        public async Task<ACMEProblem?> ValidateAsync(String             Type,
                                                      ACMEIdentifier     Identifier,
                                                      String             Token,
                                                      String             KeyAuthorization,
                                                      UInt16             HTTP01Port,
                                                      UInt16             HTTPSPort          = 443,
                                                      CancellationToken  CancellationToken  = default)
        {

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            timeout.CancelAfter(Timeout);

            try
            {
                return Type switch {
                           "http-01" => await HTTP01(Identifier, Token, KeyAuthorization, HTTP01Port, HTTPSPort, timeout.Token),
                           "dns-01"  => await DNS01 (Identifier, KeyAuthorization, timeout.Token),
                           _         => new ACMEProblem(400, "malformed", $"'{Type}' is no challenge this PKI looks at.")
                       };
            }
            catch (OperationCanceledException) when (!CancellationToken.IsCancellationRequested)
            {
                return new ACMEProblem(400, "connection", $"{Type}: no answer for '{Identifier.Proven}' within {Timeout.TotalSeconds:0} seconds.");
            }

        }

        #endregion

        #region (private) HTTP01(Identifier, Token, KeyAuthorization, Port, CancellationToken)

        /// <summary>
        /// http-01, RFC 8555, section 8.3: the key authorization at
        /// "/.well-known/acme-challenge/{token}" of the name, over plain HTTP -
        /// and where it redirects, as Let's Encrypt follows: to HTTP on the
        /// port of http-01 and to HTTPS on 443, nowhere else, so that a
        /// redirect cannot have the PKI ask a service of the host that does not
        /// serve the web (section 10.2).
        /// </summary>
        private async Task<ACMEProblem?> HTTP01(ACMEIdentifier     Identifier,
                                                String             Token,
                                                String             KeyAuthorization,
                                                UInt16             Port,
                                                UInt16             HTTPSPort,
                                                CancellationToken  CancellationToken)
        {

            var host = Identifier.Type == "ip" && IPAddress.Parse(Identifier.Value).AddressFamily == AddressFamily.InterNetworkV6
                           ? $"[{Identifier.Value}]"
                           : Identifier.Value;

            var url  = $"http://{host}{(Port == 80 ? "" : $":{Port}")}/.well-known/acme-challenge/{Token}";

            try
            {

                var       current   = new Uri(url);
                using var response  = await GetFollowingAsync(current, Port, HTTPSPort, CancellationToken);

                if (response is null)
                    return new ACMEProblem(400, "connection", $"http-01: {url} redirects more than {MaxHTTP01Redirects} times.");

                if (response.Problem is not null)
                    return response.Problem;

                if (!response.Message!.IsSuccessStatusCode)
                    return new ACMEProblem(403, "unauthorized", $"http-01: {url} answered {(Int32) response.Message.StatusCode}.");

                await using var stream = await response.Message.Content.ReadAsStreamAsync(CancellationToken);

                var buffer = new Byte[MaxHTTP01Answer];
                var length = 0;

                while (length < buffer.Length)
                {
                    var read = await stream.ReadAsync(buffer.AsMemory(length), CancellationToken);
                    if (read == 0)
                        break;
                    length += read;
                }

                // "The server SHOULD ignore whitespace characters at the end of
                // the body" - RFC 8555, section 8.3.
                var body = Encoding.ASCII.GetString(buffer, 0, length).TrimEnd();

                return body == KeyAuthorization
                           ? null
                           : new ACMEProblem(403, "incorrectResponse", $"http-01: what {url} answered is not the key authorization of the challenge.");

            }
            catch (HttpRequestException e)
            {
                return new ACMEProblem(400, "connection", $"http-01: {url} could not be reached: {e.Message}");
            }

        }

        #endregion

        #region (private) GetFollowingAsync(URL, HTTPPort, HTTPSPort, CancellationToken)

        /// <summary>
        /// The answer of a GET, or why there is none, or null where it
        /// redirected too often.
        /// </summary>
        private sealed class Followed(HttpResponseMessage? Message, ACMEProblem? Problem) : IDisposable
        {
            public HttpResponseMessage?  Message  { get; } = Message;
            public ACMEProblem?          Problem  { get; } = Problem;
            public void Dispose() => Message?.Dispose();
        }

        /// <summary>
        /// GET the URL, following its redirects - each to HTTP on the port of
        /// http-01 or to HTTPS on its port alone.
        /// </summary>
        private async Task<Followed?> GetFollowingAsync(Uri                URL,
                                                        UInt16             HTTPPort,
                                                        UInt16             HTTPSPort,
                                                        CancellationToken  CancellationToken)
        {

            var current = URL;

            for (var redirects = 0; redirects <= MaxHTTP01Redirects; redirects++)
            {

                var response = await httpClient.GetAsync(current, HttpCompletionOption.ResponseHeadersRead, CancellationToken);

                if ((Int32) response.StatusCode is not (301 or 302 or 303 or 307 or 308) || response.Headers.Location is null)
                    return new Followed(response, null);

                var target   = response.Headers.Location.IsAbsoluteUri
                                   ? response.Headers.Location
                                   : new Uri(current, response.Headers.Location);

                response.Dispose();

                var allowed  = (target.Scheme == Uri.UriSchemeHttp  && target.Port == HTTPPort) ||
                               (target.Scheme == Uri.UriSchemeHttps && target.Port == HTTPSPort);

                if (!allowed)
                    return new Followed(null, new ACMEProblem(400, "connection",
                                                              $"http-01: {URL} redirects to {target}, which is neither HTTP on port {HTTPPort} nor HTTPS on port {HTTPSPort}."));

                current      = target;

            }

            return null;

        }

        #endregion

        #region (private) DNS01(Identifier, KeyAuthorization, CancellationToken)

        /// <summary>
        /// dns-01, RFC 8555, section 8.4: the SHA-256 digest of the key
        /// authorization, base64url, as a TXT record of "_acme-challenge" below
        /// the name.
        /// </summary>
        private async Task<ACMEProblem?> DNS01(ACMEIdentifier     Identifier,
                                               String             KeyAuthorization,
                                               CancellationToken  CancellationToken)
        {

            var name      = $"_acme-challenge.{Identifier.Proven}";
            var expected  = Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(KeyAuthorization)));

            IReadOnlyList<String> records;

            try
            {
                records = await LookupTXT(name, CancellationToken);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                return new ACMEProblem(400, "dns", $"dns-01: the TXT records of '{name}' could not be read: {e.Message}");
            }

            if (records.Count == 0)
                return new ACMEProblem(400, "dns", $"dns-01: '{name}' has no TXT record.");

            return records.Any(record => record.Trim() == expected)
                       ? null
                       : new ACMEProblem(403, "incorrectResponse", $"dns-01: no TXT record of '{name}' is the digest of the key authorization of the challenge.");

        }

        #endregion


        #region Dispose()

        public void Dispose()
            => httpClient.Dispose();

        #endregion

    }

}
