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
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using org.GraphDefined.Vanaheimr.Hermod.ACME.Server;

#endregion

namespace cloud.charging.open.PKI.Tests
{

    /// <summary>
    /// What dns-01 asks the name servers: the TXT records of
    /// "_acme-challenge" below the name, through a DNSClient of Hermod and
    /// not through a lookup a test put in its place.
    /// </summary>
    public class ACMEValidatorTests
    {

        #region (class) TXTServer

        /// <summary>
        /// A name server on the loopback answering every question with one
        /// TXT record, and keeping the names it was asked for.
        /// </summary>
        private sealed class TXTServer : IDisposable
        {

            private readonly UdpClient  udp;
            private readonly String     text;

            public UInt16                   Port       { get; }
            public ConcurrentQueue<String>  Questions  { get; } = new();

            public TXTServer(String Text)
            {

                text  = Text;
                udp   = new UdpClient(new IPEndPoint(System.Net.IPAddress.Loopback, 0));
                Port  = (UInt16) ((IPEndPoint) udp.Client.LocalEndPoint!).Port;

                _ = Task.Run(Answer);

            }

            private async Task Answer()
            {
                try
                {
                    while (true)
                    {

                        var received  = await udp.ReceiveAsync();
                        var query     = received.Buffer;

                        // The question's name, label by label, after the header.
                        var labels    = new List<String>();
                        var offset    = 12;

                        while (query[offset] != 0)
                        {
                            labels.Add(Encoding.ASCII.GetString(query, offset + 1, query[offset]));
                            offset += query[offset] + 1;
                        }

                        Questions.Enqueue(String.Join('.', labels));

                        var questionEnd = offset + 5;   // the zero, type and class
                        var data        = Encoding.ASCII.GetBytes(text);
                        var answer      = new List<Byte>();

                        answer.AddRange(query[0..2]);                       // the id
                        answer.AddRange([ 0x81, 0x80 ]);                    // a response, recursion
                        answer.AddRange([ 0x00, 0x01, 0x00, 0x01 ]);        // one question, one answer
                        answer.AddRange([ 0x00, 0x00, 0x00, 0x00 ]);
                        answer.AddRange(query[12..questionEnd]);            // the question
                        answer.AddRange([ 0xC0, 0x0C ]);                    // its name
                        answer.AddRange([ 0x00, 0x10, 0x00, 0x01 ]);        // TXT, IN
                        answer.AddRange([ 0x00, 0x00, 0x00, 0x3C ]);        // 60 seconds
                        answer.AddRange([ 0x00, (Byte) (data.Length + 1), (Byte) data.Length ]);
                        answer.AddRange(data);

                        await udp.SendAsync(answer.ToArray(), answer.Count, received.RemoteEndPoint);

                    }
                }
                catch (ObjectDisposedException)
                { }
                catch (SocketException)
                { }
            }

            public void Dispose()
                => udp.Dispose();

        }

        #endregion


        #region The_TXT_Records_Of_acme_challenge_Are_Asked_For()

        /// <summary>
        /// "_acme-challenge" is no host name. It has to be asked for all the
        /// same, or no dns-01 challenge is ever valid and no wildcard issued.
        /// </summary>
        [Test]
        public async Task The_TXT_Records_Of_acme_challenge_Are_Asked_For()
        {

            using var server     = new TXTServer("the-key-authorization-digest");
            using var validator  = new ACMEValidator(new DNSClient(IPv4Address.Localhost,
                                                                   IPPort.Parse(server.Port),
                                                                   QueryTimeout:   TimeSpan.FromSeconds(2),
                                                                   UseQueryCache:  false));

            var txt = await validator.LookupTXT("_acme-challenge.www.example.org", CancellationToken.None);

            Assert.That(server.Questions,  Does.Contain("_acme-challenge.www.example.org"));
            Assert.That(txt,               Is.EqualTo(new[] { "the-key-authorization-digest" }));

        }

        #endregion

        #region DNS01ValidationMatchesDigestAndRejectsMismatch()

        [Test]
        public async Task DNS01ValidationMatchesDigestAndRejectsMismatch()
        {

            const String keyAuth = "token123.accountThumbprint";
            var digest           = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(keyAuth)));

            using var goodServer = new TXTServer(digest);
            using var good       = new ACMEValidator(new DNSClient(IPv4Address.Localhost,
                                                                   IPPort.Parse(goodServer.Port),
                                                                   QueryTimeout:   TimeSpan.FromSeconds(2),
                                                                   UseQueryCache:  false));

            var ok       = await good.ValidateAsync("dns-01", new ACMEIdentifier("dns", "www.example.org"), "token123", keyAuth, 80);
            var wildcard = await good.ValidateAsync("dns-01", new ACMEIdentifier("dns", "*.example.org"),   "token123", keyAuth, 80);

            Assert.Multiple(() => {
                Assert.That(ok,                   Is.Null);
                Assert.That(wildcard,             Is.Null);
                Assert.That(goodServer.Questions, Does.Contain("_acme-challenge.example.org"));
            });

            using var badServer = new TXTServer("wrong-digest");
            using var bad       = new ACMEValidator(new DNSClient(IPv4Address.Localhost,
                                                                  IPPort.Parse(badServer.Port),
                                                                  QueryTimeout:   TimeSpan.FromSeconds(2),
                                                                  UseQueryCache:  false));

            var mismatch = await bad.ValidateAsync("dns-01", new ACMEIdentifier("dns", "www.example.org"), "token123", keyAuth, 80);

            Assert.That(mismatch,        Is.Not.Null);
            Assert.That(mismatch!.Type,  Is.EqualTo("incorrectResponse"));

        }

        #endregion

        #region HTTP01ValidationChecksBodyStatusAndChallengeType()

        private sealed class SingleHTTPServer : IDisposable
        {

            private readonly TcpListener  listener;
            private readonly String       rawResponse;

            public UInt16 Port { get; }

            public SingleHTTPServer(String StatusLine, String Body)
            {

                rawResponse = $"{StatusLine}\r\nContent-Length: {Encoding.ASCII.GetByteCount(Body)}\r\nConnection: close\r\n\r\n{Body}";
                listener    = new TcpListener(System.Net.IPAddress.Loopback, 0);
                listener.Start();
                Port        = (UInt16) ((IPEndPoint) listener.LocalEndpoint).Port;

                _ = Task.Run(Serve);

            }

            private async Task Serve()
            {
                try
                {
                    while (true)
                    {
                        using var client = await listener.AcceptTcpClientAsync();
                        using var stream = client.GetStream();
                        var buffer       = new Byte[1024];
                        _                = await stream.ReadAsync(buffer);
                        var bytes        = Encoding.ASCII.GetBytes(rawResponse);
                        await stream.WriteAsync(bytes);
                        await stream.FlushAsync();
                    }
                }
                catch (ObjectDisposedException)
                { }
                catch (SocketException)
                { }
            }

            public void Dispose()
                => listener.Stop();

        }

        [Test]
        public async Task HTTP01ValidationChecksBodyStatusAndChallengeType()
        {

            const String token   = "tok-abc";
            const String keyAuth = "tok-abc.thumbprint";

            using var validator = new ACMEValidator(new DNSClient(IPv4Address.Localhost, IPPort.Parse(53), QueryTimeout: TimeSpan.FromSeconds(1), UseQueryCache: false));

            // Matching body with trailing whitespace (RFC 8555, section 8.3)
            using (var server = new SingleHTTPServer("HTTP/1.1 200 OK", keyAuth + "\r\n"))
            {
                var ok = await validator.ValidateAsync("http-01", new ACMEIdentifier("ip", "127.0.0.1"), token, keyAuth, server.Port);
                Assert.That(ok, Is.Null);
            }

            // Wrong body -> incorrectResponse
            using (var server = new SingleHTTPServer("HTTP/1.1 200 OK", "something-else"))
            {
                var wrong = await validator.ValidateAsync("http-01", new ACMEIdentifier("ip", "127.0.0.1"), token, keyAuth, server.Port);
                Assert.That(wrong,       Is.Not.Null);
                Assert.That(wrong!.Type, Is.EqualTo("incorrectResponse"));
            }

            // 404 -> unauthorized
            using (var server = new SingleHTTPServer("HTTP/1.1 404 Not Found", "missing"))
            {
                var missing = await validator.ValidateAsync("http-01", new ACMEIdentifier("ip", "127.0.0.1"), token, keyAuth, server.Port);
                Assert.That(missing,       Is.Not.Null);
                Assert.That(missing!.Type, Is.EqualTo("unauthorized"));
            }

            // Unknown challenge type -> malformed
            var unknown = await validator.ValidateAsync("bogus-01", new ACMEIdentifier("ip", "127.0.0.1"), token, keyAuth, 80);
            Assert.That(unknown,       Is.Not.Null);
            Assert.That(unknown!.Type, Is.EqualTo("malformed"));

        }

        #endregion

    }

}
