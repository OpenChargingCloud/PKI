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
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.ACME;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.TestKit;

using cloud.charging.open.PKI.Issuance;

using ACMESettings = cloud.charging.open.PKI.Enrollment.ACMESettings;
using ACMEProfile  = org.GraphDefined.Vanaheimr.Hermod.ACME.Server.ACMEServerProfile;
using CAA          = org.GraphDefined.Vanaheimr.Hermod.DNS.CAA;
using PKIIdentifier = org.GraphDefined.Vanaheimr.Hermod.ACME.Server.ACMEIdentifier;
using ACMERateLimit = org.GraphDefined.Vanaheimr.Hermod.ACME.Server.ACMERateLimit;
using ACMEState     = org.GraphDefined.Vanaheimr.Hermod.ACME.Server.ACMEState;
using ACMEAccount   = org.GraphDefined.Vanaheimr.Hermod.ACME.Server.ACMEAccount;

#endregion

namespace cloud.charging.open.PKI.Tests
{

    /// <summary>
    /// The ACME server of the PKI, RFC 8555, against a started PKI and as
    /// Hermod's ACME client speaks it: an account, names proven by http-01
    /// from a Hermod HTTP server and by dns-01 from a zone of the test, the
    /// certificate signed below a sub-CA of the PKI, its renewal information,
    /// and its revocation - and the PKI as strict as Let's Encrypt where a
    /// client could get it wrong.
    /// </summary>
    public class ACMETests
    {

        #region Data

        private const String  NoTimeServers  = """{ "nts": { "groups": { "legal": { "enabled": false } } } }""";

        private String                     directory  = "";
        private PKI?                       pki;
        private HTTPServer?                port80;
        private HTTP01ChallengeResponder?  http01;
        private IssuedCertificate?         root;
        private IssuedCertificate?         sub;

        /// <summary>The zone the dns-01 of the tests is written to, and looked into: name to values.</summary>
        private readonly ConcurrentDictionary<String, ConcurrentDictionary<String, Byte>> zone = new (StringComparer.OrdinalIgnoreCase);

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {

            directory = Path.Combine(Path.GetTempPath(), "pki-acme-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);

            zone.Clear();

        }

        [TearDown]
        public async Task TearDown()
        {

            if (port80 is not null)
                await port80.DisposeAsync();

            if (pki is not null)
                await pki.DisposeAsync();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            {
                // A temporary directory that outlives one test run is not worth
                // failing the run over.
            }

        }

        #endregion


        #region (helpers)

        /// <summary>
        /// A started PKI with a root and a sub-CA below it, ACME signing below
        /// the sub-CA as the given settings say, http-01 asked on a "port 80"
        /// of the test, and dns-01 looked for in the test's zone.
        /// </summary>
        private async Task<PKI> Started(Func<String, JObject>? Settings = null)
        {

            var file = Path.Combine(directory, WWCPConfigFile.DefaultFileName);
            File.WriteAllText(file, NoTimeServers);

            await TestPorts.StartedOnFreshPorts(() => pki = new PKI(HTTPPort:        TestPorts.Free(),
                                                                    AccountsPath:    Path.Combine(directory, "accounts"),
                                                                    ConfigFile:      new WWCPConfigFile(file),
                                                                    LogToConsole:    false,
                                                                    BridgeDebugLog:  false));

            Assert.That(pki!.Store.TryCreateRootCA(new SubjectName("ACME Root"), KeyAlgorithm.ECC_P256, 365, null, null, null, out root, out var error, out _), Is.True, error);
            Assert.That(pki.Store.TryIssue(root!.Id, null, CertificateProfile.SubCA, new SubjectName("ACME Sub"), KeyAlgorithm.ECC_P256, 300, [], null, null, null,
                                           out sub, out error, out _), Is.True, error);

            port80 = new HTTPServer(IPAddress: IPv4Address.Localhost, TCPPort: IPPort.Zero, AutoStart: true);
            http01 = new HTTP01ChallengeResponder();
            http01.RegisterAt(port80);

            var settings = Settings?.Invoke(sub!.Id) ?? new JObject(new JProperty("issuer", sub!.Id));
            settings["http01Port"] = port80.TCPPort.ToUInt16();

            Assert.That(ACMESettings.TryParse(settings, out var acme, out error), Is.True, error);
            Assert.That(pki.TrySetACME(acme!, out error), Is.True, error);

            pki.ACMEValidator.LookupTXT = (name, _) => Task.FromResult<IReadOnlyList<String>>(
                                                           zone.TryGetValue(name, out var values) ? [.. values.Keys] : []);

            return pki;

        }

        /// <param name="Key">The account key; a new one where none is given.</param>
        /// <param name="AllowUnadvertisedProfiles">Whether the client asks for a profile the directory does not advertise all the same - to see what the server answers to it.</param>
        private ACMEClient NewClient(ACMEAccountKey?  Key                         = null,
                                     Boolean          AllowUnadvertisedProfiles   = false)

            => new (new Uri(pki!.ACMEDirectoryAt()),
                    Key ?? ACMEAccountKey.Generate(),
                    PollInterval:               TimeSpan.FromMilliseconds(100),
                    PollTimeout:                TimeSpan.FromSeconds(20),
                    AllowUnadvertisedProfiles:  AllowUnadvertisedProfiles);

        /// <summary>
        /// What dns-01 of the tests answers with: TXT records in the zone.
        /// </summary>
        private DNS01ChallengeResponder DNS01()

            => new (Publish:   (name, value, ct) => {
                                   zone.GetOrAdd(name.TrimEnd('.'), _ => new ConcurrentDictionary<String, Byte>())[value] = 0;
                                   return Task.CompletedTask;
                               },
                    Withdraw:  (name, value, ct) => {
                                   if (zone.TryGetValue(name.TrimEnd('.'), out var values))
                                       values.TryRemove(value, out _);
                                   return Task.CompletedTask;
                               });

        /// <summary>
        /// An account made for the purpose, in the group of the given role, and
        /// the HTTP Basic credentials it signs in with.
        /// </summary>
        private async Task<AuthenticationHeaderValue> Account(User_Id Name, String Role)
        {

            var password = "correct-horse-battery-" + Guid.NewGuid().ToString("N")[..8];

            Assert.That(pki!.ExtAPI.TryGetOrganization(Organization_Id.Parse("PKI"), out var organization), Is.True);

            await pki.ExtAPI.CreateUser(Name,
                                        I18NString.Create(Languages.en, Name.ToString()),
                                        SimpleEMailAddress.Parse($"{Name}@localhost"),
                                        User2OrganizationEdgeLabel.IsMember,
                                        (Organization) organization!,
                                        Password:                  password,
                                        SkipDefaultNotifications:  true,
                                        SkipNewUserEMail:          true,
                                        SkipNewUserNotifications:  true,
                                        AcceptedEULA:              DateTimeOffset.UtcNow.AddSeconds(-1),
                                        IsAuthenticated:           true);

            Assert.That(pki.ExtAPI.TryGetUser(Name, out var stored), Is.True);
            Assert.That(pki.ExtAPI.TryGetUserGroup(UserGroup_Id.Parse(Role), out var group), Is.True);
            Assert.That((await pki.ExtAPI.AddUserToUserGroup((User) stored!, User2UserGroupEdgeLabel.IsMember, (UserGroup) group!)).IsSuccess, Is.True);

            return new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Name}:{password}")));

        }

        #region (helpers) A JWS by hand

        /// <summary>
        /// A request of ACME signed by hand: to see what the PKI makes of one a
        /// careful client would never send.
        /// </summary>
        private static async Task<(HttpStatusCode Status, JObject? Body, HttpResponseMessage Response)> PostJWS(HttpClient       HTTP,
                                                                                                                  String           URL,
                                                                                                                  JObject?         Payload,
                                                                                                                  ACMEAccountKey   Key,
                                                                                                                  String?          KeyId      = null,
                                                                                                                  String?          Nonce      = null,
                                                                                                                  String?          HeaderURL  = null)
        {

            Nonce ??= await NonceOf(HTTP, URL);

            var header = new JObject(
                             new JProperty("alg",    "ES256"),
                             new JProperty("nonce",  Nonce),
                             new JProperty("url",    HeaderURL ?? URL)
                         );

            if (KeyId is null)
                header["jwk"] = Key.JWK;
            else
                header["kid"] = KeyId;

            var protected_ = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(header.ToString(Formatting.None)));
            var payload    = Payload is null ? "" : Base64Url.EncodeToString(Encoding.UTF8.GetBytes(Payload.ToString(Formatting.None)));
            var signature  = Base64Url.EncodeToString(Key.Sign(Encoding.ASCII.GetBytes($"{protected_}.{payload}")));

            var content    = new StringContent(new JObject(new JProperty("protected", protected_), new JProperty("payload", payload), new JProperty("signature", signature)).ToString(), Encoding.UTF8);
            content.Headers.ContentType = new MediaTypeHeaderValue("application/jose+json");

            var response   = await HTTP.PostAsync(URL, content);
            var text       = await response.Content.ReadAsStringAsync();

            return (response.StatusCode, text.StartsWith('{') ? JObject.Parse(text) : null, response);

        }

        private static async Task<String> NonceOf(HttpClient HTTP, String AnyURL)
        {
            using var head = new HttpRequestMessage(HttpMethod.Head, new Uri(new Uri(AnyURL), "/acme/new-nonce"));
            using var response = await HTTP.SendAsync(head);
            return response.Headers.GetValues("Replay-Nonce").Single();
        }

        private static String? TypeOf(JObject? Problem)
            => Problem?.Value<String>("type")?.Replace("urn:ietf:params:acme:error:", "");

        #endregion

        #endregion


        #region TheSettingsOfACMEAreReadAsTheyAreWritten()

        [Test]
        public void TheSettingsOfACMEAreReadAsTheyAreWritten()
        {

            var issuer = new String('a', 64);

            var json   = JObject.Parse($$"""
                                         { "issuer": "{{issuer}}", "validDays": 30,
                                           "profiles": { "shortlived": { "issuer": "{{issuer}}", "validDays": 7, "description": "A week." },
                                                         "client":     { "issuer": "{{issuer}}", "profile": "client" } },
                                           "externalAccountRequired": true,
                                           "allowedNames": [ "lab.example.org", "10.0.0.0/8", "2001:db8::/32", "192.168.1.7" ],
                                           "challenges": [ "dns-01" ], "http01Port": 8080, "termsOfService": "https://pki.example.org/terms" }
                                         """);

            Assert.That(ACMESettings.TryParse(json, out var settings, out var error), Is.True, error);
            Assert.That(ACMESettings.TryParse(settings!.ToJSON(), out var again, out error), Is.True, error);

            Assert.Multiple(() => {

                Assert.That(again!.Default,                    Is.EqualTo(new ACMEProfile(issuer, "server", 30)));
                Assert.That(again.For("shortlived"),           Is.EqualTo(new ACMEProfile(issuer, "server", 7, "A week.")));
                Assert.That(again.For("client")!.Profile,      Is.EqualTo("client"));
                Assert.That(again.For("client")!.ValidDays,    Is.EqualTo(ACMESettings.DefaultValidDays));
                Assert.That(again.For("nothing"),              Is.Null);
                Assert.That(again.ExternalAccountRequired,     Is.True);
                Assert.That(again.Challenges,                  Is.EqualTo(new[] { "dns-01" }));
                Assert.That(again.HTTP01Port,                  Is.EqualTo(8080));
                Assert.That(again.TermsOfService,              Is.EqualTo("https://pki.example.org/terms"));

                Assert.That(again.Allows("dns", "lab.example.org"),      Is.True,  "a domain stands for itself");
                Assert.That(again.Allows("dns", "cs1.lab.example.org"),  Is.True,  "and for every name below it");
                Assert.That(again.Allows("dns", "evillab.example.org"),  Is.False, "but not for a name that merely ends like it");
                Assert.That(again.Allows("dns", "example.org"),          Is.False);
                Assert.That(again.Allows("ip",  "10.20.30.40"),          Is.True);
                Assert.That(again.Allows("ip",  "11.0.0.1"),             Is.False);
                Assert.That(again.Allows("ip",  "2001:db8::1"),          Is.True);
                Assert.That(again.Allows("ip",  "192.168.1.7"),          Is.True,  "an address stands for itself");
                Assert.That(again.Allows("ip",  "192.168.1.8"),          Is.False);

                Assert.That(ACMESettings.TryParse(null, out var none, out _), Is.True);
                Assert.That(none!.Enabled,                                    Is.False);
                Assert.That(none.Allows("dns", "anything.example"),           Is.True, "no allowed names are every name");

                Assert.That(ACMESettings.TryParse(JObject.Parse($$"""{ "issuer": "{{issuer}}", "profile": "subCA" }"""), out _, out _),     Is.False, "ACME makes no CA");
                Assert.That(ACMESettings.TryParse(JObject.Parse($$"""{ "issuer": "{{issuer}}", "challenges": [ "tls-alpn-01" ], "tlsAlpn01Port": 8443 }"""), out var alpn, out _), Is.True);
                Assert.That(alpn!.Challenges,                                                                                                                  Is.EqualTo(new[] { "tls-alpn-01" }));
                Assert.That(alpn.TLSALPN01Port,                                                                                                                Is.EqualTo(8443));
                Assert.That(ACMESettings.TryParse(alpn.ToJSON(), out var alpnAgain, out _), Is.True);
                Assert.That(alpnAgain!.TLSALPN01Port,                                                                                                          Is.EqualTo(8443), "read as written");
                Assert.That(ACMESettings.TryParse(JObject.Parse($$"""{ "issuer": "{{issuer}}", "challenges": [ "tls-sni-01" ] }"""), out _, out _),  Is.False, "tls-sni-01 is not looked at");
                Assert.That(ACMESettings.TryParse(JObject.Parse($$"""{ "issuer": "{{issuer}}", "tlsAlpn01Port": 0 }"""), out _, out _),              Is.False);
                Assert.That(ACMESettings.TryParse(JObject.Parse($$"""{ "issuer": "{{issuer}}", "allowedNames": [ "10.0.0.0/33" ] }"""), out _, out _), Is.False);

                Assert.That(alpn.ChecksCAA,                                                                                                                    Is.False, "CAA is looked at where the settings name the CA's identities");
                Assert.That(ACMESettings.TryParse(JObject.Parse($$"""{ "issuer": "{{issuer}}", "caaIdentities": [ "PKI.example.org", "pki.example.org", "ca.example.net" ] }"""), out var caa, out _), Is.True);
                Assert.That(caa!.CAAIdentities,                                                                                                                Is.EqualTo(new[] { "pki.example.org", "ca.example.net" }), "lower case, once each");
                Assert.That(caa.ChecksCAA,                                                                                                                     Is.True);
                Assert.That(ACMESettings.TryParse(caa.ToJSON(), out var caaAgain, out _), Is.True);
                Assert.That(caaAgain!.CAAIdentities,                                                                                                           Is.EqualTo(caa.CAAIdentities), "read as written");
                Assert.That(ACMESettings.TryParse(JObject.Parse($$"""{ "issuer": "{{issuer}}", "caaIdentities": [ "https://pki.example.org" ] }"""), out _, out _), Is.False, "a domain, not a URL");
                Assert.That(ACMESettings.TryParse(JObject.Parse($$"""{ "issuer": "{{issuer}}", "caaIdentities": "pki.example.org" }"""), out _, out _),           Is.False, "a list");

                Assert.That(caa.NewOrdersPerAccount,                                                                                                           Is.Null, "no rate limit by default");
                Assert.That(ACMESettings.TryParse(JObject.Parse($$"""{ "issuer": "{{issuer}}", "rateLimits": { "newOrdersPerAccount": { "count": 300, "seconds": 10800 } } }"""), out var limited, out _), Is.True);
                Assert.That(limited!.NewOrdersPerAccount,                                                                                                      Is.EqualTo(new ACMERateLimit(300, TimeSpan.FromHours(3))));
                Assert.That(ACMESettings.TryParse(limited.ToJSON(), out var limitedAgain, out _), Is.True);
                Assert.That(limitedAgain!.NewOrdersPerAccount,                                                                                                 Is.EqualTo(limited.NewOrdersPerAccount), "read as written");
                Assert.That(ACMESettings.TryParse(JObject.Parse($$"""{ "issuer": "{{issuer}}", "rateLimits": { "newOrdersPerAccount": { "count": 0, "seconds": 60 } } }"""), out _, out _),  Is.False, "one at least");
                Assert.That(ACMESettings.TryParse(JObject.Parse($$"""{ "issuer": "{{issuer}}", "rateLimits": { "newOrdersPerAccount": { "count": 5 } } }"""), out _, out _),                 Is.False, "within how long");
                Assert.That(ACMESettings.TryParse(JObject.Parse($$"""{ "issuer": "{{issuer}}", "rateLimits": { "newAccountsPerIP": { "count": 5, "seconds": 60 } } }"""), out _, out _),    Is.False, "no limit the PKI does not know");

            });

        }

        #endregion

        #region AClientIsSignedACertificate_ByHTTP01_AndRenewsAndRevokesIt()

        [Test]
        public async Task AClientIsSignedACertificate_ByHTTP01_AndRenewsAndRevokesIt()
        {

            await Started();

            using var http   = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            using var client = NewClient();

            #region The directory

            var directory = JObject.Parse(await http.GetStringAsync(pki!.ACMEDirectoryAt()));

            Assert.That(directory.Value<String>("newAccount"),  Does.EndWith("/acme/new-account"));
            Assert.That(directory.Value<String>("renewalInfo"), Does.EndWith("/acme/renewal-info"));
            Assert.That(directory["meta"]!.Value<Boolean>("externalAccountRequired"), Is.False);

            #endregion

            var account     = await client.CreateAccountAsync(["admin@example.org"]);
            Assert.That(account.Created, Is.True);

            var certificate = await client.ObtainCertificateAsync(["Localhost", "127.0.0.1"], [ http01! ]);

            #region What was signed, and by whom

            Assert.That(certificate.Identifiers.Select(identifier => identifier.Value), Is.EquivalentTo(new[] { "localhost", "127.0.0.1" }));
            Assert.That(certificate.Certificate.Issuer,                                 Is.EqualTo("CN=ACME Sub"));
            Assert.That(certificate.Certificate.GetNameInfo(X509NameType.SimpleName, false), Is.EqualTo("localhost"));
            Assert.That(certificate.Chain.Intermediates.Select(one => one.Subject),     Is.EqualTo(new[] { "CN=ACME Sub" }), "the sub-CA comes along, the root does not");
            Assert.That(http01!.Open,                                                   Is.EqualTo(0), "the answers are taken away again");

            var issued = pki.Store.Get(PKIStore.Normalized(certificate.Certificate.GetCertHashString(HashAlgorithmName.SHA256)));

            Assert.That(issued,                              Is.Not.Null, "the certificate is in the store, as every certificate the PKI makes");
            Assert.That(issued!.Profile,                     Is.EqualTo(CertificateProfile.Server));
            Assert.That(issued.CreatedBy,                    Does.StartWith("ACME account "));
            Assert.That(issued.HasPrivateKey,                Is.False, "the key stays with the client");
            Assert.That((issued.NotAfter - issued.NotBefore).TotalDays, Is.EqualTo(ACMESettings.DefaultValidDays).Within(1));

            var serverAuth = certificate.Certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<Oid>().Select(oid => oid.Value);
            Assert.That(serverAuth, Does.Contain("1.3.6.1.5.5.7.3.1"));

            #endregion

            #region Renewal information, and a renewal proven already

            var window = await client.GetRenewalInfoAsync(certificate.Certificate);

            Assert.That(window,                  Is.Not.Null);
            Assert.That(window!.Start,           Is.GreaterThan(DateTimeOffset.UtcNow.AddDays(50)));
            Assert.That(window.End,              Is.LessThan(certificate.NotAfter));

            var renewed = await client.ObtainCertificateAsync(["localhost", "127.0.0.1"], [], Replacing: certificate.Certificate);

            Assert.That(renewed.Certificate.Thumbprint, Is.Not.EqualTo(certificate.Certificate.Thumbprint),
                        "a second certificate, without anybody answering a challenge: the names are proven for the account already");

            var e = await Assert.ThrowsAsync<ACMEException>(() => client.NewOrderAsync([ ACMEIdentifier.From("localhost") ],
                                                                                 Replaces: ACMEClient.CertificateIdentifier(certificate.Certificate)));
            Assert.That(e!.Problem?.ShortType, Is.EqualTo("alreadyReplaced"));

            #endregion

            #region Revoked

            await client.RevokeCertificateAsync(certificate.Certificate, Reason: 4);

            Assert.That(pki.Store.Get(issued.Id)!.RevokedAt, Is.Not.Null);

            window = await client.GetRenewalInfoAsync(certificate.Certificate);
            Assert.That(window!.End, Is.LessThan(DateTimeOffset.UtcNow), "a revoked certificate is renewed at once");

            e = await Assert.ThrowsAsync<ACMEException>(() => client.RevokeCertificateAsync(certificate.Certificate));
            Assert.That(e!.Problem?.ShortType, Is.EqualTo("alreadyRevoked"));

            // Another account proved nothing, and revokes nothing.
            using var stranger = NewClient();
            await stranger.CreateAccountAsync();
            e = await Assert.ThrowsAsync<ACMEException>(() => stranger.RevokeCertificateAsync(renewed.Certificate));
            Assert.That(e!.Problem?.ShortType, Is.EqualTo("unauthorized"));

            #endregion

            #region The account is remembered after a restart

            Assert.That(File.ReadAllText(pki.ACMEState.File), Does.Contain(account.URL.ToString().Split('/').Last()));

            #endregion

        }

        #endregion

        #region AWildcardIsProvenByDNS01_AndAProfileIsTaken()

        [Test]
        public async Task AWildcardIsProvenByDNS01_AndAProfileIsTaken()
        {

            await Started(sub => new JObject(
                                     new JProperty("issuer",    sub),
                                     new JProperty("profiles",  new JObject(
                                                                    new JProperty("shortlived", new JObject(new JProperty("issuer", sub), new JProperty("validDays", 7)))
                                                                ))
                                 ));

            // Asks for the profile the server does not offer all the same: the
            // client would refuse it before the server sees it otherwise
            // (draft-ietf-acme-profiles, section 4).
            using var client = NewClient(AllowUnadvertisedProfiles: true);
            await client.CreateAccountAsync();

            var certificate = await client.ObtainCertificateAsync(["*.lab.example.org", "lab.example.org"], [ DNS01() ], Profile: "shortlived");

            Assert.That(certificate.Identifiers.Select(identifier => identifier.Value), Is.EquivalentTo(new[] { "*.lab.example.org", "lab.example.org" }));
            Assert.That((certificate.NotAfter - certificate.NotBefore).TotalDays,       Is.EqualTo(7).Within(1));
            Assert.That(zone.Values.Sum(values => values.Count),                        Is.EqualTo(0), "the records are taken away again");

            var e = await Assert.ThrowsAsync<ACMEException>(() => client.NewOrderAsync([ ACMEIdentifier.From("other.example.org") ], Profile: "longlived"));
            Assert.That(e!.Problem?.ShortType, Is.EqualTo("invalidProfile"));

        }

        #endregion

        #region NewOrdersAreCountedWithinTheirWindow()

        /// <summary>
        /// The rate limit of new orders of an account (RFC 8555, section 6.6):
        /// a sliding window - the next order is taken once the oldest counted
        /// has left it, and the Retry-After says when that is - and of each
        /// account alone.
        /// </summary>
        [Test]
        public void NewOrdersAreCountedWithinTheirWindow()
        {

            var clock   = new Clock(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero));
            var state   = new ACMEState(Path.Combine(directory, "rate-limits.json"), clock);
            var limit   = new ACMERateLimit(2, TimeSpan.FromSeconds(60));
            var first   = Account("first");
            var second  = Account("second");

            Assert.That(state.TryCountNewOrder(first, limit, out _),               Is.True);
            clock.Now += TimeSpan.FromSeconds(10);
            Assert.That(state.TryCountNewOrder(first, limit, out _),               Is.True);
            Assert.That(state.TryCountNewOrder(first, limit, out var retryAfter),  Is.False, "the third within the minute");
            Assert.That(retryAfter,                                                Is.EqualTo(TimeSpan.FromSeconds(50)), "until the first leaves the window");
            Assert.That(state.TryCountNewOrder(second, limit, out _),              Is.True,  "the limit of one account is none of another");

            clock.Now += TimeSpan.FromSeconds(49);
            Assert.That(state.TryCountNewOrder(first, limit, out retryAfter),      Is.False);
            Assert.That(retryAfter,                                                Is.EqualTo(TimeSpan.FromSeconds(1)));

            clock.Now += TimeSpan.FromSeconds(1);
            Assert.That(state.TryCountNewOrder(first, limit, out _),               Is.True,  "the first has left the window");
            Assert.That(state.TryCountNewOrder(first, limit, out retryAfter),      Is.False, "the second has not");
            Assert.That(retryAfter,                                                Is.EqualTo(TimeSpan.FromSeconds(10)));

            static ACMEAccount Account(String Id)
                => new (Id, new JObject(new JProperty("crv", "P-256"), new JProperty("kty", "EC"), new JProperty("x", Id), new JProperty("y", Id)),
                        [], "valid", DateTimeOffset.UnixEpoch, true, null, null);

        }

        private sealed class Clock(DateTimeOffset Start) : TimeProvider
        {

            public DateTimeOffset Now { get; set; } = Start;

            public override DateTimeOffset GetUtcNow() => Now;

        }

        #endregion

        #region ANewOrderBeyondTheLimitIsRateLimited_WithARetryAfter()

        /// <summary>
        /// With "rateLimits", a new order beyond the limit of the account is
        /// the problem "rateLimited" with a Retry-After, which Hermod's client
        /// does not wait out - it is longer than it waits - and says.
        /// </summary>
        [Test]
        public async Task ANewOrderBeyondTheLimitIsRateLimited_WithARetryAfter()
        {

            await Started(sub => new JObject(
                                     new JProperty("issuer",      sub),
                                     new JProperty("rateLimits",  new JObject(new JProperty("newOrdersPerAccount", new JObject(new JProperty("count", 2), new JProperty("seconds", 3600)))))
                                 ));

            using var client = NewClient();
            await client.CreateAccountAsync();

            await client.NewOrderAsync([ ACMEIdentifier.From("one.example.org") ]);
            await client.NewOrderAsync([ ACMEIdentifier.From("two.example.org") ]);

            var e = await Assert.ThrowsAsync<ACMEException>(() => client.NewOrderAsync([ ACMEIdentifier.From("three.example.org") ]));

            Assert.That(e!.Problem?.ShortType,  Is.EqualTo("rateLimited"), e.Message);
            Assert.That(e.RetryAfter,           Is.Not.Null.And.InRange(TimeSpan.FromSeconds(3500), TimeSpan.FromSeconds(3600)));

            using var other = NewClient();
            await other.CreateAccountAsync();
            await other.NewOrderAsync([ ACMEIdentifier.From("three.example.org") ]);

        }

        #endregion

        #region AnAddressIsProvenByTLSALPN01_WhereAskedFor()

        /// <summary>
        /// tls-alpn-01 (RFC 8737) where the settings name it: an address
        /// proven by Hermod's responder, which the PKI shakes hands with by
        /// "acme-tls/1" and the reverse name of the address (RFC 8738, section
        /// 6) - offered alone, which is enough for an address and a name both.
        /// Without "challenges", it is not offered.
        /// </summary>
        [Test]
        public async Task AnAddressIsProvenByTLSALPN01_WhereAskedFor()
        {

            Assert.That(ACMESettings.None.Challenges, Is.EqualTo(new[] { "http-01", "dns-01" }), "tls-alpn-01 is asked for");

            var alpnPort = TestPorts.Free().ToUInt16();

            await Started(sub => new JObject(
                                     new JProperty("issuer",         sub),
                                     new JProperty("challenges",     new JArray("tls-alpn-01")),
                                     new JProperty("tlsAlpn01Port",  alpnPort)
                                 ));

            using var client = NewClient();
            await client.CreateAccountAsync();

            await using var responder = new TLSALPN01ChallengeResponder(new IPEndPoint(System.Net.IPAddress.Loopback, alpnPort));

            var certificate = await client.ObtainCertificateAsync(["127.0.0.1"], [ responder ]);

            Assert.That(certificate.Identifiers.Select(identifier => identifier.Value), Is.EqualTo(new[] { "127.0.0.1" }));

            var order       = await client.NewOrderAsync([ ACMEIdentifier.From("alpn.example.org") ]);
            Assert.That(order.Identifiers.Select(identifier => identifier.Value),       Is.EqualTo(new[] { "alpn.example.org" }), "a name is ordered too, with tls-alpn-01 alone");
            Assert.That(responder.Answered,                                             Is.GreaterThan(0), "the PKI asked the responder");

        }

        #endregion

        #region TheCAARecordsOfANameAreReadAsRFC8659Says()

        /// <summary>
        /// The CAA records of RFC 8659 as the PKI reads them: the first RRset
        /// climbing from the name, "issue" and "issuewild", a critical property
        /// not known, a value that does not parse, an address, and a name
        /// server that fails.
        /// </summary>
        [Test]
        public async Task TheCAARecordsOfANameAreReadAsRFC8659Says()
        {

            await Started();

            var records = new Dictionary<String, CAA[]>(StringComparer.OrdinalIgnoreCase) {
                              [ "example.org" ]                  = [ Record(0,   "issue",      "pki.example.org") ],
                              [ "other.example.org" ]            = [ Record(0,   "issue",      "another-ca.example") ],
                              [ "both.example.org" ]             = [ Record(0,   "issue",      "another-ca.example"),
                                                                     Record(0,   "issue",      " PKI.Example.Org ; accounturi=https://pki.example.org/acme/acct/1") ],
                              [ "nobody.example.org" ]           = [ Record(0,   "issue",      ";") ],
                              [ "garbled.example.org" ]          = [ Record(0,   "issue",      "%%%%%"),
                                                                     Record(0,   "issue",      "pki.example.org; =x") ],
                              [ "wild.example.org" ]             = [ Record(0,   "issue",      "pki.example.org"),
                                                                     Record(0,   "issuewild",  ";") ],
                              [ "critical.example.org" ]         = [ Record(128, "tbs",        "unknown"),
                                                                     Record(0,   "issue",      "pki.example.org") ],
                              [ "notcritical.example.org" ]      = [ Record(0,   "tbs",        "unknown"),
                                                                     Record(0,   "issue",      "pki.example.org") ],
                              [ "iodef.example.net" ]            = [ Record(0,   "iodef",      "mailto:caa@example.net") ],
                              [ "criticaliodef.example.net" ]    = [ Record(128, "iodef",      "mailto:caa@example.net") ]
                          };

            var asked = new List<String>();

            pki!.ACMEValidator.LookupCAA = (name, _) => {
                                               lock (asked)
                                                   asked.Add(name);
                                               return name == "failing.example.com"
                                                          ? throw new TimeoutException("no answer")
                                                          : Task.FromResult<IReadOnlyList<CAA>>(records.TryGetValue(name, out var found) ? found : []);
                                           };

            async Task<String?> Check(String Value, String Type = "dns")
                => (await pki.ACMEValidator.CheckCAAAsync(new PKIIdentifier(Type, Value), [ "pki.example.org" ]))?.Type;

            await Assert.MultipleAsync(async () => {

                Assert.That(await Check("www.example.org"),           Is.Null,          "the parent's \"issue\" of this CA");
                Assert.That(asked,                                    Is.EqualTo(new[] { "www.example.org", "example.org" }), "climbing stops at the first RRset");

                Assert.That(await Check("www.example.com"),           Is.Null,          "no CAA at all");
                Assert.That(asked,                                    Does.Contain("com").And.Not.Contain(""), "up to the top label, the root not asked");

                Assert.That(await Check("www.other.example.org"),     Is.EqualTo("caa"), "the first RRset names another CA, the one of the parent does not count");
                Assert.That(await Check("both.example.org"),          Is.Null,          "of several, one naming this CA, case and parameters aside");
                Assert.That(await Check("nobody.example.org"),        Is.EqualTo("caa"), "\";\" names nobody");
                Assert.That(await Check("garbled.example.org"),       Is.EqualTo("caa"), "a value that does not parse names nobody");

                Assert.That(await Check("wild.example.org"),          Is.Null,          "\"issuewild\" is not looked at for a name of no wildcard");
                Assert.That(await Check("*.wild.example.org"),        Is.EqualTo("caa"), "\"issuewild\" alone for a wildcard where there is one");
                Assert.That(await Check("*.example.org"),             Is.Null,          "\"issue\" for a wildcard where there is no \"issuewild\"");

                Assert.That(await Check("critical.example.org"),      Is.EqualTo("caa"), "a critical property not known forbids it");
                Assert.That(await Check("notcritical.example.org"),   Is.Null,          "one not critical does not");
                Assert.That(await Check("iodef.example.net"),         Is.Null,          "\"iodef\" alone restricts nothing");
                Assert.That(await Check("criticaliodef.example.net"), Is.EqualTo("caa"), "a critical \"iodef\", which the PKI does not report to, forbids it");

                Assert.That(await Check("www.failing.example.com"),   Is.EqualTo("dns"), "nothing is signed without the records");
                Assert.That(await Check("192.0.2.1", "ip"),           Is.Null,          "CAA says nothing of addresses");

            });

            static CAA Record(Byte Flags, String Tag, String Value)
                => new (org.GraphDefined.Vanaheimr.Hermod.DNS.DomainName.Parse("example.org"),
                        org.GraphDefined.Vanaheimr.Hermod.DNS.DNSQueryClasses.IN,
                        TimeSpan.FromMinutes(5),
                        Flags,
                        Tag,
                        Value);

        }

        #endregion

        #region CAAIsCheckedRightBeforeSigning_WhereTheSettingsNameTheCA()

        /// <summary>
        /// With "caaIdentities", the directory names them (RFC 8555, section
        /// 7.1.1), and a ready order of a name whose CAA records name another
        /// CA is refused at its finalization with the problem "caa", and is
        /// invalid; one of a name without CAA records is signed.
        /// </summary>
        [Test]
        public async Task CAAIsCheckedRightBeforeSigning_WhereTheSettingsNameTheCA()
        {

            await Started(sub => new JObject(
                                     new JProperty("issuer",         sub),
                                     new JProperty("caaIdentities",  new JArray("pki.example.org"))
                                 ));

            var forbidden = new [] { new CAA(org.GraphDefined.Vanaheimr.Hermod.DNS.DomainName.Parse("forbidden.example.org"),
                                             org.GraphDefined.Vanaheimr.Hermod.DNS.DNSQueryClasses.IN,
                                             TimeSpan.FromMinutes(5),
                                             0, "issue", "another-ca.example") };

            pki!.ACMEValidator.LookupCAA = (name, _) => Task.FromResult<IReadOnlyList<CAA>>(name == "forbidden.example.org" ? forbidden : []);

            using var http   = new HttpClient();
            var directory    = JObject.Parse(await http.GetStringAsync(pki.ACMEDirectoryAt()));

            Assert.That(directory["meta"]?["caaIdentities"]?.Values<String>(), Is.EqualTo(new[] { "pki.example.org" }));

            using var client = NewClient();
            await client.CreateAccountAsync();

            var e = await Assert.ThrowsAsync<ACMEException>(() => client.ObtainCertificateAsync(["www.forbidden.example.org"], [ DNS01() ]));

            Assert.That(e!.Problem?.ShortType,                                     Is.EqualTo("caa"), e.Message);
            Assert.That(pki.Store.Find(CommonName: "www.forbidden.example.org"),   Is.Empty);

            var certificate = await client.ObtainCertificateAsync(["www.allowed.example.org"], [ DNS01() ]);

            Assert.That(certificate.Identifiers.Select(identifier => identifier.Value), Is.EqualTo(new[] { "www.allowed.example.org" }));

        }

        #endregion

        #region AChallengeNotAnswered_LeavesTheOrderInvalid()

        [Test]
        public async Task AChallengeNotAnswered_LeavesTheOrderInvalid()
        {

            await Started();

            using var client = NewClient();
            await client.CreateAccountAsync();

            // A dns-01 that publishes nothing: the zone stays empty.
            var silent = new DNS01ChallengeResponder(Publish: (_, _, _) => Task.CompletedTask, Withdraw: (_, _, _) => Task.CompletedTask);

            var e = await Assert.ThrowsAsync<ACMEException>(() => client.ObtainCertificateAsync(["nothing.example.org"], [ silent ]));

            Assert.That(e!.Message, Does.Contain("_acme-challenge.nothing.example.org"));
            Assert.That(pki!.Store.Find(CommonName: "nothing.example.org"), Is.Empty);

        }

        #endregion

        #region OnlyTheNamesAllowedAreSigned()

        [Test]
        public async Task OnlyTheNamesAllowedAreSigned()
        {

            await Started(sub => new JObject(
                                     new JProperty("issuer",        sub),
                                     new JProperty("allowedNames",  new JArray("lab.example.org", "127.0.0.0/8"))
                                 ));

            using var client = NewClient();
            await client.CreateAccountAsync();

            var e = await Assert.ThrowsAsync<ACMEException>(() => client.NewOrderAsync([ ACMEIdentifier.From("www.example.com") ]));
            Assert.That(e!.Problem?.ShortType, Is.EqualTo("rejectedIdentifier"));

            e = await Assert.ThrowsAsync<ACMEException>(() => client.NewOrderAsync([ ACMEIdentifier.From("10.0.0.1") ]));
            Assert.That(e!.Problem?.ShortType, Is.EqualTo("rejectedIdentifier"));

            var order = await client.NewOrderAsync([ ACMEIdentifier.From("cs1.lab.example.org"), ACMEIdentifier.From("127.0.0.2") ]);
            Assert.That(order.Status, Is.EqualTo("pending"));

        }

        #endregion

        #region AnExternalAccountBinding_IsAKeyOfThePKI_UsedOnce()

        [Test]
        public async Task AnExternalAccountBinding_IsAKeyOfThePKI_UsedOnce()
        {

            await Started(sub => new JObject(
                                     new JProperty("issuer",                   sub),
                                     new JProperty("externalAccountRequired",  true)
                                 ));

            var registrar = await Account(User_Id.Parse("registrar7"), "registrar");
            var operator_ = await Account(User_Id.Parse("operator7"),  "operator");

            using var http = new HttpClient { BaseAddress = new Uri(pki!.WebInterfaceURL.ToString()), Timeout = TimeSpan.FromSeconds(30) };

            async Task<HttpResponseMessage> NewKeyAs(AuthenticationHeaderValue Who)
            {
                using var post = new HttpRequestMessage(HttpMethod.Post, "api/v1/pki/acme/eab") { Content = new StringContent("""{ "description": "CSMS 1" }""", Encoding.UTF8, "application/json") };
                post.Headers.Authorization = Who;
                return await http.SendAsync(post);
            }

            Assert.That((await NewKeyAs(operator_)).StatusCode, Is.EqualTo(HttpStatusCode.Forbidden), "a key is made by whoever may sign certificates");

            var made   = await NewKeyAs(registrar);
            Assert.That(made.StatusCode, Is.EqualTo(HttpStatusCode.Created));

            var key    = JObject.Parse(await made.Content.ReadAsStringAsync());
            var kid    = key.Value<String>("kid")!;
            var hmac   = key.Value<String>("hmacKey")!;

            #region Without the binding, and with a wrong one, nothing is opened

            using var accountKey = ACMEAccountKey.Generate();

            var (status, problem, _) = await PostJWS(http, pki.ACMEDirectoryAt().Replace("/directory", "/new-account"),
                                                     new JObject(new JProperty("termsOfServiceAgreed", true)), accountKey);

            Assert.That(status,           Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(TypeOf(problem),  Is.EqualTo("externalAccountRequired"));

            using var wrong = NewClient(accountKey);
            var e = await Assert.ThrowsAsync<ACMEException>(() => wrong.CreateAccountAsync(EABKeyId: kid, EABHMACKey: Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32))));
            Assert.That(e!.Problem?.ShortType, Is.EqualTo("unauthorized"));

            #endregion

            using var client = NewClient(accountKey);
            var account      = await client.CreateAccountAsync(["csms@example.org"], EABKeyId: kid, EABHMACKey: hmac);

            Assert.That(account.Created, Is.True);
            Assert.That(pki.ACMEState.Accounts().Single().VouchedForBy, Is.EqualTo("registrar7"));
            Assert.That(pki.ACMEState.ExternalAccountKey(kid)!.BoundTo, Is.Not.Null);

            // The account object has the binding as it was sent (RFC 8555,
            // section 7.3.4) - S-6 of the PKIConformanceTests.
            var (_, accountObject, _) = await PostJWS(http, client.AccountURL!.ToString(), null, accountKey, KeyId: client.AccountURL!.ToString());
            var binding               = accountObject?["externalAccountBinding"] as JObject;

            Assert.That(binding,                                                       Is.Not.Null, accountObject?.ToString());
            Assert.That(binding!.Value<String>("protected"),                           Is.EqualTo(pki.ACMEState.Accounts().Single().ExternalAccountBinding!.Value<String>("protected")));
            Assert.That(JObject.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(binding.Value<String>("protected")!))).Value<String>("kid"), Is.EqualTo(kid));

            // The key opened one account, and opens no other.
            using var another = NewClient();
            e = await Assert.ThrowsAsync<ACMEException>(() => another.CreateAccountAsync(EABKeyId: kid, EABHMACKey: hmac));
            Assert.That(e!.Problem?.ShortType, Is.EqualTo("unauthorized"));

            // The list says the key, never its MAC key.
            using var list = new HttpRequestMessage(HttpMethod.Get, "api/v1/pki/acme/eab");
            list.Headers.Authorization = registrar;
            var listed = await (await http.SendAsync(list)).Content.ReadAsStringAsync();
            Assert.That(listed, Does.Contain(kid));
            Assert.That(listed, Does.Not.Contain(hmac));

            // And the account is signed its certificate.
            var certificate = await client.ObtainCertificateAsync(["localhost"], [ http01! ]);
            Assert.That(certificate.Certificate.Issuer, Is.EqualTo("CN=ACME Sub"));

            // Eight clients at once with one key of a binding: one account.
            Assert.That(pki.ACMEState.TryNewExternalAccountKey("race", "registrar7", out var raced, out var raceError), Is.True, raceError);

            var racers  = Enumerable.Range(0, 8).Select(_ => NewClient()).ToList();
            var results = await Task.WhenAll(racers.Select(async racer => {
                              try   { return (await racer.CreateAccountAsync(EABKeyId: raced!.KeyId, EABHMACKey: Base64Url.EncodeToString(raced.MACKey))).Created; }
                              catch (ACMEException) { return false; }
                          }));

            Assert.That(results.Count(created => created), Is.EqualTo(1), "a key of an external account binding opens one account");
            Assert.That(pki.ACMEState.Accounts().Count(one => one.ExternalAccount == raced!.KeyId), Is.EqualTo(1));

            racers.ForEach(racer => racer.Dispose());

        }

        #endregion

        #region ARequestIsCheckedAsLetsEncryptChecksIt()

        [Test]
        public async Task ARequestIsCheckedAsLetsEncryptChecksIt()
        {

            await Started();

            using var http      = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            using var key       = ACMEAccountKey.Generate();
            var       newAccount = pki!.ACMEDirectoryAt().Replace("/directory", "/new-account");
            var       newOrder   = pki.ACMEDirectoryAt().Replace("/directory", "/new-order");
            var       body       = new JObject(new JProperty("termsOfServiceAgreed", true));

            var (status, problem, response) = await PostJWS(http, newAccount, body, key, Nonce: "never-handed-out");
            Assert.That(TypeOf(problem),  Is.EqualTo("badNonce"));
            Assert.That(response.Headers.Contains("Replay-Nonce"), Is.True, "a problem comes with a fresh nonce, too");

            var nonce = await NonceOf(http, newAccount);
            (status, problem, _) = await PostJWS(http, newAccount, body, key, Nonce: nonce);
            Assert.That(status, Is.EqualTo(HttpStatusCode.Created));

            (_, problem, _) = await PostJWS(http, newAccount, body, key, Nonce: nonce);
            Assert.That(TypeOf(problem),  Is.EqualTo("badNonce"), "a nonce is good once");

            (status, problem, _) = await PostJWS(http, newAccount, body, key, HeaderURL: newOrder);
            Assert.That(status,           Is.EqualTo(HttpStatusCode.Unauthorized));
            Assert.That(TypeOf(problem),  Is.EqualTo("unauthorized"), "a JWS is good for the URL it names");

            (_, problem, _) = await PostJWS(http, newOrder, new JObject(new JProperty("identifiers", new JArray())), key);
            Assert.That(TypeOf(problem),  Is.EqualTo("malformed"), "an order is signed by the account, named by its kid");

            (_, problem, _) = await PostJWS(http, newOrder, new JObject(), key, KeyId: newAccount.Replace("/new-account", "/acct/0000"));
            Assert.That(TypeOf(problem),  Is.EqualTo("accountDoesNotExist"));

            using var stranger = ACMEAccountKey.Generate();
            var accountURL = (await PostJWS(http, newAccount, new JObject(new JProperty("onlyReturnExisting", true)), key)).Response.Headers.Location!.ToString();

            (status, _, _) = await PostJWS(http, newOrder, new JObject(new JProperty("identifiers", new JArray(new JObject(new JProperty("type", "dns"), new JProperty("value", "x.example.org"))))),
                                          stranger, KeyId: accountURL);
            Assert.That(status, Is.EqualTo(HttpStatusCode.BadRequest), "a request of an account is signed by its key, and by no other");

            (_, problem, _) = await PostJWS(http, newOrder, new JObject(new JProperty("identifiers", new JArray(new JObject(new JProperty("type", "email"), new JProperty("value", "a@example.org"))))),
                                           key, KeyId: accountURL);
            Assert.That(TypeOf(problem),  Is.EqualTo("unsupportedIdentifier"));

            (_, problem, _) = await PostJWS(http, newAccount, new JObject(new JProperty("onlyReturnExisting", true)), stranger);
            Assert.That(TypeOf(problem),  Is.EqualTo("accountDoesNotExist"));

            // Deactivated, the account signs nothing any more.
            (status, _, _) = await PostJWS(http, accountURL, new JObject(new JProperty("status", "deactivated")), key, KeyId: accountURL);
            Assert.That(status, Is.EqualTo(HttpStatusCode.OK));

            (status, problem, _) = await PostJWS(http, newOrder, new JObject(), key, KeyId: accountURL);
            Assert.That(status,           Is.EqualTo(HttpStatusCode.Unauthorized));
            Assert.That(TypeOf(problem),  Is.EqualTo("unauthorized"));

        }

        #endregion

        #region AnAccountGetsANewKey()

        [Test]
        public async Task AnAccountGetsANewKey()
        {

            await Started();

            using var http    = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            using var oldKey  = ACMEAccountKey.Generate();
            using var newKey  = ACMEAccountKey.Generate();

            using var client  = NewClient(oldKey);
            var account       = await client.CreateAccountAsync();
            var keyChange     = pki!.ACMEDirectoryAt().Replace("/directory", "/key-change");

            // The inner JWS: signed by the new key, no nonce, for the same URL.
            var innerHeader   = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(new JObject(new JProperty("alg", "ES256"), new JProperty("jwk", newKey.JWK), new JProperty("url", keyChange)).ToString(Formatting.None)));
            var innerPayload  = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(new JObject(new JProperty("account", account.URL.ToString()), new JProperty("oldKey", oldKey.JWK)).ToString(Formatting.None)));
            var inner         = new JObject(new JProperty("protected", innerHeader),
                                            new JProperty("payload",   innerPayload),
                                            new JProperty("signature", Base64Url.EncodeToString(newKey.Sign(Encoding.ASCII.GetBytes($"{innerHeader}.{innerPayload}")))));

            var (status, _, _) = await PostJWS(http, keyChange, inner, oldKey, KeyId: account.URL.ToString());
            Assert.That(status, Is.EqualTo(HttpStatusCode.OK));

            using var withNew = NewClient(newKey);
            Assert.That((await withNew.FindAccountAsync())?.URL, Is.EqualTo(account.URL), "the new key is the account now");

            using var withOld = NewClient(oldKey);
            Assert.That(await withOld.FindAccountAsync(), Is.Null, "and the old one is none");

        }

        #endregion

        #region WhatACMESignsIsTheAdministratorsToSay()

        [Test]
        public async Task WhatACMESignsIsTheAdministratorsToSay()
        {

            await Started();

            var admin     = await Account(User_Id.Parse("admin8"),     "systemadmin");
            var registrar = await Account(User_Id.Parse("registrar8"), "registrar");

            using var http = new HttpClient { BaseAddress = new Uri(pki!.WebInterfaceURL.ToString()), Timeout = TimeSpan.FromSeconds(30) };

            async Task<HttpResponseMessage> PutAs(AuthenticationHeaderValue Who, JObject Settings)
            {
                using var put = new HttpRequestMessage(HttpMethod.Put, "api/v1/pki/acme") { Content = new StringContent(Settings.ToString(), Encoding.UTF8, "application/json") };
                put.Headers.Authorization = Who;
                return await http.SendAsync(put);
            }

            var settings = new JObject(new JProperty("issuer", sub!.Id), new JProperty("validDays", 30), new JProperty("allowedNames", new JArray("lab.example.org")));

            Assert.That((await PutAs(registrar, settings)).StatusCode,  Is.EqualTo(HttpStatusCode.Forbidden));
            Assert.That((await PutAs(admin,     new JObject(new JProperty("issuer", new String('b', 64))))).StatusCode, Is.EqualTo(HttpStatusCode.BadRequest), "no CA of this PKI");

            var answer = await PutAs(admin, settings);
            Assert.That(answer.StatusCode, Is.EqualTo(HttpStatusCode.OK));

            var json = JObject.Parse(await answer.Content.ReadAsStringAsync());
            Assert.That(json.Value<Int32>("validDays"),            Is.EqualTo(30));
            Assert.That(json.Value<Boolean>("enabled"),            Is.True);
            Assert.That(json["issuers"]![0]!["problem"]!.Type,     Is.EqualTo(JTokenType.Null));

            Assert.That(File.ReadAllText(pki.ConfigFile.Path), Does.Contain("\"acme\""), "kept in the configuration file");

            // Nothing signed any more: the directory is gone.
            Assert.That((await PutAs(admin, new JObject())).StatusCode, Is.EqualTo(HttpStatusCode.OK));
            Assert.That((await http.GetAsync("acme/directory")).StatusCode, Is.EqualTo(HttpStatusCode.NotFound));

        }

        #endregion

        #region The operator's JSON API of ACME

        // What no ACME client reaches: below "v1/pki/acme" of the JSON API, the
        // settings, the accounts and the keys of external account bindings. The
        // PKIConformanceTests configure the PKI in-process, so their mutation
        // sweep found all of it unwatched (MUTATION.md there, the block
        // "operator"); these are the tests that watch it.

        /// <summary>
        /// A request below "v1/pki/acme" of the JSON API as the given account,
        /// or as nobody where none is given - and, where CrossSite, as a browser
        /// sends one that another site made it send (Sec-Fetch-Site).
        /// </summary>
        private async Task<(HttpStatusCode Status, String Body)> OperatorAPI(HttpMethod                  Method,
                                                                             String                      Path,
                                                                             AuthenticationHeaderValue?  Who,
                                                                             String?                     Body        = null,
                                                                             Boolean                     CrossSite   = false)
        {

            using var http     = new HttpClient { BaseAddress = new Uri(pki!.WebInterfaceURL.ToString()), Timeout = TimeSpan.FromSeconds(30) };
            using var request  = new HttpRequestMessage(Method, "api/v1/pki/acme" + Path);

            if (Body is not null)
                request.Content = new StringContent(Body, Encoding.UTF8, "application/json");

            if (Who is not null)
                request.Headers.Authorization = Who;

            if (CrossSite)
                request.Headers.Add("Sec-Fetch-Site", "cross-site");

            using var response = await http.SendAsync(request);

            return (response.StatusCode, await response.Content.ReadAsStringAsync());

        }

        #region NobodySignedIn_SeesOrChangesNothingOfACME()

        [Test]
        public async Task NobodySignedIn_SeesOrChangesNothingOfACME()
        {

            await Started();

            var admin        = await Account(User_Id.Parse("admin10"), "systemadmin");
            var (_, made)    = await OperatorAPI(HttpMethod.Post, "/eab", admin, """{ "description": "CSMS 10" }""");
            var kid          = JObject.Parse(made).Value<String>("kid")!;

            using var client = NewClient();
            await client.CreateAccountAsync(["csms10@example.org"]);
            var account      = pki!.ACMEState.Accounts().Single();

            foreach (var (method, path, body) in new (HttpMethod, String, String?)[] {
                                                     (HttpMethod.Get,     "",                         null),
                                                     (HttpMethod.Put,     "",                         "{}"),
                                                     (HttpMethod.Get,     "/accounts",                null),
                                                     (HttpMethod.Delete,  "/accounts/" + account.Id,  null),
                                                     (HttpMethod.Get,     "/eab",                     null),
                                                     (HttpMethod.Post,    "/eab",                     "{}"),
                                                     (HttpMethod.Delete,  "/eab/" + kid,              null)
                                                 })
            {
                var (status, answer) = await OperatorAPI(method, path, null, body);
                Assert.That(status, Is.EqualTo(HttpStatusCode.Unauthorized), $"{method} {path}: {answer}");
            }

            Assert.That(pki.ACME.Enabled,                                Is.True,     "ACME still signs");
            Assert.That(pki.ACMEState.Account(account.Id)!.Status,       Is.EqualTo("valid"));
            Assert.That(pki.ACMEState.ExternalAccountKey(kid),           Is.Not.Null);
            Assert.That(pki.ACMEState.ExternalAccountKeys().Count,       Is.EqualTo(1), "no key made");

        }

        #endregion

        #region AChangeOfACMEFromAnotherSite_IsRefused_ARead_IsNot()

        /// <summary>
        /// A change that a browser says another site made it send is refused
        /// before it is looked at, whoever's credentials it carries; a read is
        /// answered - what the other site gets to see of it, CORS says.
        /// </summary>
        [Test]
        public async Task AChangeOfACMEFromAnotherSite_IsRefused_ARead_IsNot()
        {

            await Started();

            var admin        = await Account(User_Id.Parse("admin11"), "systemadmin");
            var (_, made)    = await OperatorAPI(HttpMethod.Post, "/eab", admin, """{ "description": "CSMS 11" }""");
            var kid          = JObject.Parse(made).Value<String>("kid")!;

            using var client = NewClient();
            await client.CreateAccountAsync(["csms11@example.org"]);
            var account      = pki!.ACMEState.Accounts().Single();

            foreach (var (method, path, body) in new (HttpMethod, String, String?)[] {
                                                     (HttpMethod.Put,     "",                         "{}"),
                                                     (HttpMethod.Delete,  "/accounts/" + account.Id,  null),
                                                     (HttpMethod.Post,    "/eab",                     "{}"),
                                                     (HttpMethod.Delete,  "/eab/" + kid,              null)
                                                 })
            {
                var (status, answer) = await OperatorAPI(method, path, admin, body, CrossSite: true);
                Assert.That(status, Is.EqualTo(HttpStatusCode.Forbidden), $"{method} {path}: {answer}");
            }

            Assert.That(pki.ACME.Enabled,                                Is.True,     "ACME still signs");
            Assert.That(pki.ACMEState.Account(account.Id)!.Status,       Is.EqualTo("valid"));
            Assert.That(pki.ACMEState.ExternalAccountKey(kid),           Is.Not.Null);
            Assert.That(pki.ACMEState.ExternalAccountKeys().Count,       Is.EqualTo(1), "no key made");

            foreach (var path in new[] { "", "/accounts", "/eab" })
            {
                var (status, answer) = await OperatorAPI(HttpMethod.Get, path, admin, CrossSite: true);
                Assert.That(status, Is.EqualTo(HttpStatusCode.OK), $"GET {path}: {answer}");
            }

        }

        #endregion

        #region AnAccountOfACME_IsListed_AndDeactivatedByTheAdministrator()

        [Test]
        public async Task AnAccountOfACME_IsListed_AndDeactivatedByTheAdministrator()
        {

            await Started();

            var admin      = await Account(User_Id.Parse("admin12"),     "systemadmin");
            var registrar  = await Account(User_Id.Parse("registrar12"), "registrar");
            var operator_  = await Account(User_Id.Parse("operator12"),  "operator");

            using var first  = NewClient();
            using var second = NewClient();
            await first. CreateAccountAsync(["first@example.org"]);
            await second.CreateAccountAsync(["second@example.org"]);

            var id = pki!.ACMEState.Accounts().Single(account => account.Contacts.Contains("mailto:first@example.org")).Id;

            #region Listed, to whoever may read

            var (status, body) = await OperatorAPI(HttpMethod.Get, "", operator_);
            Assert.That(status,                                      Is.EqualTo(HttpStatusCode.OK), body);
            Assert.That(JObject.Parse(body).Value<Int32>("accounts"), Is.EqualTo(2));

            (status, body) = await OperatorAPI(HttpMethod.Get, "/accounts", operator_);
            Assert.That(status, Is.EqualTo(HttpStatusCode.OK), body);

            var listed = JArray.Parse(body).Cast<JObject>().Single(account => account.Value<String>("id") == id);
            Assert.That(listed.Value<String>("status"),               Is.EqualTo("valid"));
            Assert.That(listed["contact"]!.Values<String>(),          Is.EqualTo(new[] { "mailto:first@example.org" }));
            Assert.That(listed.Value<String>("keyType"),              Is.EqualTo("EC P-256"));
            Assert.That(listed.Value<Int32>("certificates"),          Is.EqualTo(0));

            #endregion

            #region Deactivated by the administrator alone, and once

            Assert.That((await OperatorAPI(HttpMethod.Delete, "/accounts/" + id, operator_)).Status,  Is.EqualTo(HttpStatusCode.Forbidden));
            Assert.That((await OperatorAPI(HttpMethod.Delete, "/accounts/" + id, registrar)).Status,  Is.EqualTo(HttpStatusCode.Forbidden));
            Assert.That((await OperatorAPI(HttpMethod.Delete, "/accounts/none",  admin)).Status,      Is.EqualTo(HttpStatusCode.NotFound));
            Assert.That(pki.ACMEState.Account(id)!.Status, Is.EqualTo("valid"));

            (status, body) = await OperatorAPI(HttpMethod.Delete, "/accounts/" + id, admin);
            Assert.That(status,                                     Is.EqualTo(HttpStatusCode.OK), body);
            Assert.That(JObject.Parse(body).Value<String>("status"), Is.EqualTo("deactivated"));
            Assert.That(pki.ACMEState.Account(id)!.Status,          Is.EqualTo("deactivated"));

            (status, body) = await OperatorAPI(HttpMethod.Delete, "/accounts/" + id, admin);
            Assert.That(status, Is.EqualTo(HttpStatusCode.Conflict), body);

            (status, body) = await OperatorAPI(HttpMethod.Get, "", admin);
            Assert.That(JObject.Parse(body).Value<Int32>("accounts"), Is.EqualTo(1), "a valid account is counted, a deactivated one not");

            #endregion

            // Its key signs nothing any more (RFC 8555, section 7.3.6).
            var e = await Assert.ThrowsAsync<ACMEException>(() => first.ObtainCertificateAsync(["localhost"], [ http01! ]));
            Assert.That(e!.Problem?.ShortType, Is.EqualTo("unauthorized"));

        }

        #endregion

        #region AKeyOfABinding_IsMadeListedAndTakenAway_ByWhoMaySign()

        [Test]
        public async Task AKeyOfABinding_IsMadeListedAndTakenAway_ByWhoMaySign()
        {

            await Started(sub => new JObject(
                                     new JProperty("issuer",                   sub),
                                     new JProperty("externalAccountRequired",  true)
                                 ));

            var registrar  = await Account(User_Id.Parse("registrar13"), "registrar");
            var operator_  = await Account(User_Id.Parse("operator13"),  "operator");

            #region Made: with a description, without one, and never with one that is no text

            var (status, body) = await OperatorAPI(HttpMethod.Post, "/eab", registrar);
            Assert.That(status,                                                Is.EqualTo(HttpStatusCode.Created), "no body at all: " + body);
            var bare = JObject.Parse(body);
            Assert.That(bare["description"]!.Type,                             Is.EqualTo(JTokenType.Null));

            (status, body) = await OperatorAPI(HttpMethod.Post, "/eab", registrar, """{ "description": "CSMS 13" }""");
            Assert.That(status,                                                Is.EqualTo(HttpStatusCode.Created), body);
            var described = JObject.Parse(body);
            Assert.That(described.Value<String>("description"),                Is.EqualTo("CSMS 13"));
            Assert.That(pki!.ACMEState.ExternalAccountKey(described.Value<String>("kid")!)!.Description, Is.EqualTo("CSMS 13"));

            (status, body) = await OperatorAPI(HttpMethod.Post, "/eab", registrar, """{ "description": null }""");
            Assert.That(status,                                                Is.EqualTo(HttpStatusCode.Created), body);

            (status, body) = await OperatorAPI(HttpMethod.Post, "/eab", registrar, """{ "description": 13 }""");
            Assert.That(status,                                                Is.EqualTo(HttpStatusCode.BadRequest), body);

            Assert.That(pki.ACMEState.ExternalAccountKeys().Count,             Is.EqualTo(3));

            #endregion

            #region Counted while they are not bound

            (status, body) = await OperatorAPI(HttpMethod.Get, "", operator_);
            Assert.That(JObject.Parse(body).Value<Int32>("externalAccountKeys"), Is.EqualTo(3), body);

            using var bound = NewClient();
            await bound.CreateAccountAsync(["bound@example.org"], EABKeyId: bare.Value<String>("kid"), EABHMACKey: bare.Value<String>("hmacKey"));

            (status, body) = await OperatorAPI(HttpMethod.Get, "", operator_);
            Assert.That(JObject.Parse(body).Value<Int32>("externalAccountKeys"), Is.EqualTo(2), "a key bound is counted no more: " + body);

            #endregion

            #region Taken away by who may sign, and then no account is opened with it

            var kid = described.Value<String>("kid")!;

            Assert.That((await OperatorAPI(HttpMethod.Delete, "/eab/" + kid,  operator_)).Status,  Is.EqualTo(HttpStatusCode.Forbidden));
            Assert.That((await OperatorAPI(HttpMethod.Delete, "/eab/none",    registrar)).Status,  Is.EqualTo(HttpStatusCode.NotFound));
            Assert.That(pki.ACMEState.ExternalAccountKey(kid), Is.Not.Null);

            (status, body) = await OperatorAPI(HttpMethod.Delete, "/eab/" + kid, registrar);
            Assert.That(status,                                       Is.EqualTo(HttpStatusCode.NoContent), body);
            Assert.That(pki.ACMEState.ExternalAccountKey(kid),        Is.Null);
            Assert.That((await OperatorAPI(HttpMethod.Get, "/eab", operator_)).Body, Does.Not.Contain(kid));
            Assert.That((await OperatorAPI(HttpMethod.Delete, "/eab/" + kid, registrar)).Status, Is.EqualTo(HttpStatusCode.NotFound), "taken away once");

            using var late = NewClient();
            var e = await Assert.ThrowsAsync<ACMEException>(() => late.CreateAccountAsync(EABKeyId: kid, EABHMACKey: described.Value<String>("hmacKey")));
            Assert.That(e!.Problem?.ShortType, Is.EqualTo("unauthorized"));

            #endregion

            // The key of a bound account taken away: the account stays.
            (status, body) = await OperatorAPI(HttpMethod.Delete, "/eab/" + bare.Value<String>("kid"), registrar);
            Assert.That(status, Is.EqualTo(HttpStatusCode.NoContent), body);
            Assert.That(pki.ACMEState.Accounts().Single().Status, Is.EqualTo("valid"));

        }

        #endregion

        #region WhatTheOperatorChangesOfACME_IsWritten_OrNotDone()

        /// <summary>
        /// Where the state of ACME can not be written - a disk that is full -
        /// what the operator asked for is not done: it is refused, and the
        /// accounts and keys stay as they are, in memory as on disk.
        /// </summary>
        [Test]
        public async Task WhatTheOperatorChangesOfACME_IsWritten_OrNotDone()
        {

            await Started();

            var admin        = await Account(User_Id.Parse("admin14"), "systemadmin");
            var (_, made)    = await OperatorAPI(HttpMethod.Post, "/eab", admin, """{ "description": "CSMS 14" }""");
            var kid          = JObject.Parse(made).Value<String>("kid")!;

            using var client = NewClient();
            await client.CreateAccountAsync(["csms14@example.org"]);
            var account      = pki!.ACMEState.Accounts().Single();

            // The PKI writes its state beside the file and moves it over it: a
            // directory of that name fails every write, on Windows as on Linux.
            var blocker      = Path.Combine(pki.Store.Directory, "acme", "accounts.json.tmp");
            Directory.CreateDirectory(blocker);

            try
            {

                var (status, body) = await OperatorAPI(HttpMethod.Delete, "/eab/" + kid, admin);
                Assert.That(status,                                    Is.EqualTo(HttpStatusCode.InternalServerError), body);
                Assert.That(pki.ACMEState.ExternalAccountKey(kid),     Is.Not.Null, "the key is not taken away");

                (status, body) = await OperatorAPI(HttpMethod.Delete, "/accounts/" + account.Id, admin);
                Assert.That(status,                                    Is.EqualTo(HttpStatusCode.InternalServerError), body);
                Assert.That(pki.ACMEState.Account(account.Id)!.Status, Is.EqualTo("valid"), "the account is not deactivated");

                (status, body) = await OperatorAPI(HttpMethod.Post, "/eab", admin, "{}");
                Assert.That(status,                                    Is.EqualTo(HttpStatusCode.InternalServerError), body);
                Assert.That(pki.ACMEState.ExternalAccountKeys().Count, Is.EqualTo(1), "no key is made");

            }
            finally
            {
                Directory.Delete(blocker);
            }

            // And once it can be written again, it is done.
            Assert.That((await OperatorAPI(HttpMethod.Delete, "/eab/" + kid, admin)).Status, Is.EqualTo(HttpStatusCode.NoContent));
            Assert.That(pki.ACMEState.ExternalAccountKey(kid), Is.Null);

        }

        #endregion

        #endregion

        #region WhatNoServerKnowsIsAProblemOfACME_NotA500()

        /// <summary>
        /// A reason of revocation beyond 32 bits (S-18 of the
        /// PKIConformanceTests) and a CSR of a key on a curve nobody knows
        /// (S-19) are problems of ACME, not a 500 serverInternal.
        /// </summary>
        [Test]
        public async Task WhatNoServerKnowsIsAProblemOfACME_NotA500()
        {

            await Started();

            using var http    = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            var       key     = ACMEAccountKey.Generate();
            using var client  = NewClient(key);

            await client.CreateAccountAsync();

            var certificate = await client.ObtainCertificateAsync(["localhost"], [ http01! ]);
            var accountURL  = client.AccountURL!.ToString();

            #region S-18: a reason beyond 32 bits

            var revokeCert = pki!.ACMEDirectoryAt().Replace("/directory", "/revoke-cert");

            foreach (var reason in new[] { 1L << 32, Int64.MaxValue })
            {

                var (status, problem, _) = await PostJWS(http, revokeCert,
                                                         new JObject(new JProperty("certificate", Base64Url.EncodeToString(certificate.Certificate.RawData)),
                                                                     new JProperty("reason",      reason)),
                                                         key, KeyId: accountURL);

                Assert.That(status,           Is.EqualTo(HttpStatusCode.BadRequest), reason.ToString());
                Assert.That(TypeOf(problem),  Is.EqualTo("badRevocationReason"),     reason.ToString());

            }

            #endregion

            #region S-19: a CSR of a key on a curve nobody knows

            // The names are proven for the account already: the order is ready.
            var order = await client.NewOrderAsync([ ACMEIdentifier.From("localhost") ]);
            Assert.That(order.Status, Is.EqualTo("ready"));

            using var csrKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var der          = new CertificateRequest("CN=localhost", csrKey, HashAlgorithmName.SHA256).CreateSigningRequest();

            // P-256, 1.2.840.10045.3.1.7, becomes 1.2.840.10045.3.1.11.
            var p256         = new Byte[] { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
            var at           = der.AsSpan().IndexOf(p256);
            Assert.That(at, Is.GreaterThan(0));
            der[at + p256.Length - 1] = 0x0B;

            var (finalizeStatus, finalizeProblem, _) = await PostJWS(http, order.Finalize.ToString(),
                                                                     new JObject(new JProperty("csr", Base64Url.EncodeToString(der))),
                                                                     key, KeyId: accountURL);

            Assert.That(finalizeStatus,           Is.EqualTo(HttpStatusCode.BadRequest));
            Assert.That(TypeOf(finalizeProblem),  Is.EqualTo("badCSR"));

            #endregion

        }

        #endregion

        #region TheResourcesAreFetchedAsRFC8555Asks()

        /// <summary>
        /// RFC 8555, section 6.3: a GET of what is POSTed to is 405 and a
        /// problem of the type "malformed" (S-4 of the PKIConformanceTests),
        /// and the directory and newNonce are fetched by POST-as-GET too (S-5).
        /// </summary>
        [Test]
        public async Task TheResourcesAreFetchedAsRFC8555Asks()
        {

            await Started();

            using var http    = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            var       key     = ACMEAccountKey.Generate();
            using var client  = NewClient(key);

            await client.CreateAccountAsync();

            var accountURL    = client.AccountURL!.ToString();
            var directoryURL  = pki!.ACMEDirectoryAt();

            #region S-4: a GET is 405 malformed

            foreach (var resource in new[] { "new-account", "new-order", "revoke-cert", "key-change", "acct/abc", "order/abc", "authz/abc", "chall/abc", "finalize/abc", "cert/abc" })
            {

                using var answer = await http.GetAsync(directoryURL.Replace("/directory", "/" + resource));
                var problem      = JObject.Parse(await answer.Content.ReadAsStringAsync());

                Assert.That(answer.StatusCode,                         Is.EqualTo(HttpStatusCode.MethodNotAllowed), resource);
                Assert.That(answer.Content.Headers.ContentType?.MediaType, Is.EqualTo("application/problem+json"), resource);
                Assert.That(TypeOf(problem),                           Is.EqualTo("malformed"),                     resource);
                Assert.That(answer.Content.Headers.Allow,              Does.Contain("POST"),                        resource);

            }

            #endregion

            #region S-5: the directory and newNonce by POST-as-GET

            var (status, directory, _) = await PostJWS(http, directoryURL, null, key, KeyId: accountURL);

            Assert.That(status,                                Is.EqualTo(HttpStatusCode.OK));
            Assert.That(directory?.Value<String>("newNonce"),  Does.EndWith("/acme/new-nonce"));

            var (nonceStatus, _, nonceAnswer) = await PostJWS(http, directoryURL.Replace("/directory", "/new-nonce"), null, key, KeyId: accountURL);

            Assert.That((Int32) nonceStatus,                          Is.InRange(200, 299));
            Assert.That(nonceAnswer.Headers.Contains("Replay-Nonce"), Is.True);

            var (_, problem2, _) = await PostJWS(http, directoryURL, new JObject(), key, KeyId: accountURL);
            Assert.That(TypeOf(problem2), Is.EqualTo("malformed"), "a POST-as-GET has an empty payload");

            #endregion

        }

        #endregion

        #region WhatAnOrderSaysIsCheckedAsRFC8555And9773Ask()

        /// <summary>
        /// What an order says, checked: an "xn--" label that is no A-label
        /// (S-8), an address not in dotted decimal (S-9), what it "replaces"
        /// reflected (S-10) and replaced once and for one of its names (S-11),
        /// a CSR of another account's key (S-7), and the profiles of the
        /// directory as URLs (S-12).
        /// </summary>
        [Test]
        public async Task WhatAnOrderSaysIsCheckedAsRFC8555And9773Ask()
        {

            await Started(sub => new JObject(
                                     new JProperty("issuer",    sub),
                                     new JProperty("profiles",  new JObject(
                                                                    new JProperty("shortlived", new JObject(new JProperty("issuer", sub), new JProperty("validDays", 7), new JProperty("description", "A week, & no more.")))
                                                                ))
                                 ));

            using var http      = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            var       key       = ACMEAccountKey.Generate();
            using var client    = NewClient(key);

            await client.CreateAccountAsync();

            var accountURL      = client.AccountURL!.ToString();
            var newOrder        = pki!.ACMEDirectoryAt().Replace("/directory", "/new-order");

            static JObject OrderOf(String Type, String Value, String? Replaces = null)
            {
                var order = new JObject(new JProperty("identifiers", new JArray(new JObject(new JProperty("type", Type), new JProperty("value", Value)))));
                if (Replaces is not null)
                    order["replaces"] = Replaces;
                return order;
            }

            #region S-12: the profiles of the directory are URLs

            var profiles = JObject.Parse(await http.GetStringAsync(pki.ACMEDirectoryAt()))["meta"]!["profiles"]!.Value<String>("shortlived");

            Assert.That(Uri.IsWellFormedUriString(profiles, UriKind.Absolute), Is.True, profiles);
            Assert.That(Uri.UnescapeDataString(profiles!), Is.EqualTo("data:text/plain;charset=utf-8,A week, & no more."));

            #endregion

            #region S-8: an "xn--" label is an A-label

            var (status, problem, _) = await PostJWS(http, newOrder, OrderOf("dns", "xn--99999999999999.example.org"), key, KeyId: accountURL);
            Assert.That(TypeOf(problem), Is.EqualTo("rejectedIdentifier"), problem?.ToString());

            (status, _, _) = await PostJWS(http, newOrder, OrderOf("dns", "xn--mnchen-3ya.example.org"), key, KeyId: accountURL);
            Assert.That(status, Is.EqualTo(HttpStatusCode.Created), "münchen.example.org");

            #endregion

            #region S-9: an address of IPv4 in dotted decimal

            foreach (var written in new[] { "010.0.0.1", "127.1", "0x7f.0.0.1", "3221225985" })
            {
                (status, problem, _) = await PostJWS(http, newOrder, OrderOf("ip", written), key, KeyId: accountURL);
                Assert.That(TypeOf(problem), Is.EqualTo("malformed"), written);
            }

            (status, _, _) = await PostJWS(http, newOrder, OrderOf("ip", "10.0.0.1"), key, KeyId: accountURL);
            Assert.That(status, Is.EqualTo(HttpStatusCode.Created), "10.0.0.1");

            #endregion

            var certificate = await client.ObtainCertificateAsync(["localhost", "127.0.0.1"], [ http01! ]);
            var replaces    = ACMEClient.CertificateIdentifier(certificate.Certificate)!;

            #region S-11: one of its names, replaced once

            (status, problem, _) = await PostJWS(http, newOrder, OrderOf("dns", "other.example.org", replaces), key, KeyId: accountURL);
            Assert.That(status, Is.EqualTo(HttpStatusCode.BadRequest), "an order of none of its names replaces nothing");

            (status, var order, var answer) = await PostJWS(http, newOrder, OrderOf("dns", "localhost", replaces), key, KeyId: accountURL);
            Assert.That(status, Is.EqualTo(HttpStatusCode.Created), order?.ToString());

            (status, problem, _) = await PostJWS(http, newOrder, OrderOf("ip", "127.0.0.1", replaces), key, KeyId: accountURL);
            Assert.That(status,           Is.EqualTo(HttpStatusCode.Conflict), "replaced by the order pending already");
            Assert.That(TypeOf(problem),  Is.EqualTo("alreadyReplaced"));

            #endregion

            #region S-10: what it replaces, said again

            Assert.That(order!.Value<String>("replaces"), Is.EqualTo(replaces), "in the response");

            var (_, later, _) = await PostJWS(http, answer.Headers.Location!.ToString(), null, key, KeyId: accountURL);
            Assert.That(later!.Value<String>("replaces"), Is.EqualTo(replaces), "in the order asked for later");

            #endregion

            #region S-7: a CSR of another account's key

            var strangerKey     = ACMEAccountKey.Generate();
            using var stranger  = NewClient(strangerKey);
            await stranger.CreateAccountAsync();

            using var ecdsa     = ECDsa.Create();
            ecdsa.ImportFromPem(strangerKey.ToPem());

            var request         = new CertificateRequest("CN=localhost", ecdsa, HashAlgorithmName.SHA256);
            var san             = new SubjectAlternativeNameBuilder();
            san.AddDnsName("localhost");
            request.CertificateExtensions.Add(san.Build());

            Assert.That(order.Value<String>("status"), Is.EqualTo("ready"));

            (status, problem, _) = await PostJWS(http, order.Value<String>("finalize")!,
                                                 new JObject(new JProperty("csr", Base64Url.EncodeToString(request.CreateSigningRequest()))),
                                                 key, KeyId: accountURL);

            Assert.That(TypeOf(problem), Is.EqualTo("badCSR"), "the key of another account is no key of a certificate");

            #endregion

        }

        #endregion

        #region AnEmptyCommonNameIsNone()

        /// <summary>
        /// A CSR of an address alone with a common name of the empty string,
        /// as win-acme sends it, is signed: "" is no name asked for (I-1 of
        /// the PKIConformanceTests), as Boulder reads it.
        /// </summary>
        [Test]
        public async Task AnEmptyCommonNameIsNone()
        {

            await Started();

            using var http    = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            var       key     = ACMEAccountKey.Generate();
            using var client  = NewClient(key);

            await client.CreateAccountAsync();
            await client.ObtainCertificateAsync(["127.0.0.1"], [ http01! ]);

            // The address is proven for the account already: the order is ready.
            var order       = await client.NewOrderAsync([ ACMEIdentifier.From("127.0.0.1") ]);
            Assert.That(order.Status, Is.EqualTo("ready"));

            // CN of an empty UTF8String, which X500DistinguishedNameBuilder
            // refuses to write.
            var subject     = new X500DistinguishedName([ 0x30, 0x0B, 0x31, 0x09, 0x30, 0x07, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x00 ]);

            using var csrKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request     = new CertificateRequest(subject, csrKey, HashAlgorithmName.SHA256);
            var san         = new SubjectAlternativeNameBuilder();
            san.AddIpAddress(System.Net.IPAddress.Loopback);
            request.CertificateExtensions.Add(san.Build());

            var der         = request.CreateSigningRequest();
            Assert.That(CertificateRequest.LoadSigningRequest(der, HashAlgorithmName.SHA256).SubjectName.Name, Is.EqualTo("CN=\"\"").Or.EqualTo("CN="), "a common name of the empty string");

            var (status, finalized, _) = await PostJWS(http, order.Finalize.ToString(),
                                                       new JObject(new JProperty("csr", Base64Url.EncodeToString(der))),
                                                       key, KeyId: client.AccountURL!.ToString());

            Assert.That(status,                               Is.EqualTo(HttpStatusCode.OK), finalized?.ToString());
            Assert.That(finalized!.Value<String>("status"),   Is.EqualTo("valid"));

        }

        #endregion

        #region AnOrderWithoutAProfileSaysTheOneItGets()

        /// <summary>
        /// An order that names no profile, where there is one profile and no
        /// default, is signed as that one - and says so (S-20 of the
        /// PKIConformanceTests; draft-ietf-acme-profiles-03, section 4).
        /// </summary>
        [Test]
        public async Task AnOrderWithoutAProfileSaysTheOneItGets()
        {

            await Started(sub => new JObject(
                                     new JProperty("profiles",  new JObject(
                                                                    new JProperty("shortlived", new JObject(new JProperty("issuer", sub), new JProperty("validDays", 7)))
                                                                ))
                                 ));

            Assert.That(pki!.ACME.Default, Is.Null, "no default");

            using var http    = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            var       key     = ACMEAccountKey.Generate();
            using var client  = NewClient(key);

            await client.CreateAccountAsync();

            var (status, order, answer) = await PostJWS(http, pki.ACMEDirectoryAt().Replace("/directory", "/new-order"),
                                                        new JObject(new JProperty("identifiers", new JArray(new JObject(new JProperty("type", "ip"), new JProperty("value", "127.0.0.1"))))),
                                                        key, KeyId: client.AccountURL!.ToString());

            Assert.That(status,                           Is.EqualTo(HttpStatusCode.Created), order?.ToString());
            Assert.That(order!.Value<String>("profile"),  Is.EqualTo("shortlived"), "in the response");

            var (_, later, _) = await PostJWS(http, answer.Headers.Location!.ToString(), null, key, KeyId: client.AccountURL!.ToString());
            Assert.That(later!.Value<String>("profile"),  Is.EqualTo("shortlived"), "in the order asked for later");

            // And it is signed as that profile.
            var certificate = await client.ObtainCertificateAsync(["localhost"], [ http01! ]);
            Assert.That((certificate.NotAfter - certificate.NotBefore).TotalDays, Is.EqualTo(7).Within(1), "signed as the one profile");

        }

        #endregion

        #region RequestsOfOneKeyAtOnceAreAnswered200ButTheFirst()

        /// <summary>
        /// Requests of one key that arrive at once open one account, and every
        /// one but the request that opened it is answered 200 with its URL, as
        /// it would be one after the other (RFC 8555, section 7.3.1) - S-21 of
        /// the PKIConformanceTests. Each request carries a binding of a key of
        /// its own, whose JWK has white space in it: the PKI reads it between
        /// looking for the key's account and opening one, which widens the
        /// window of the race so that most rounds meet it.
        /// </summary>
        [Test]
        public async Task RequestsOfOneKeyAtOnceAreAnswered200ButTheFirst()
        {

            await Started();

            using var http  = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
            var       url   = pki!.ACMEDirectoryAt().Replace("/directory", "/new-account");

            JObject Binding(org.GraphDefined.Vanaheimr.Hermod.ACME.Server.ACMEExternalAccountKey Key, String JWK)
            {
                var protected_ = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(new JObject(new JProperty("alg", "HS256"), new JProperty("kid", Key.KeyId), new JProperty("url", url)).ToString(Formatting.None)));
                var payload    = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(JWK));
                var signature  = Base64Url.EncodeToString(HMACSHA256.HashData(Key.MACKey, Encoding.ASCII.GetBytes($"{protected_}.{payload}")));
                return new JObject(new JProperty("protected", protected_), new JProperty("payload", payload), new JProperty("signature", signature));
            }

            for (var round = 1; round <= 5; round++)
            {

                using var key       = ACMEAccountKey.Generate();
                var       jwk       = key.JWK.ToString(Formatting.None).Insert(1, new String(' ', 256_000));
                var       payloads  = new List<JObject>();

                for (var i = 0; i < 16; i++)
                {
                    Assert.That(pki.ACMEState.TryNewExternalAccountKey($"round {round}, {i}", "tests", out var binding, out var error), Is.True, error);
                    payloads.Add(new JObject(new JProperty("termsOfServiceAgreed", true), new JProperty("externalAccountBinding", Binding(binding!, jwk))));
                }

                // A nonce each, fetched at once - which opens as many
                // connections - and then the requests let go together.
                var nonces   = await Task.WhenAll(payloads.Select(_ => NonceOf(http, url)));
                var go       = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var sends    = payloads.Select(async (payload, i) => {
                                                   await go.Task;
                                                   return await PostJWS(http, url, payload, key, Nonce: nonces[i]);
                                               }).ToArray();

                go.SetResult();

                var answers  = await Task.WhenAll(sends);
                var shown    = $"round {round}: " + String.Join(", ", answers.Select(answer => $"{(Int32) answer.Status} {answer.Body?.Value<String>("detail")}"));

                Assert.That(answers.Count(answer => answer.Status == HttpStatusCode.Created),               Is.EqualTo(1),                                             shown);
                Assert.That(answers.Select(answer => answer.Status),                                        Is.All.AnyOf(HttpStatusCode.OK, HttpStatusCode.Created),  shown);
                Assert.That(answers.Select(answer => answer.Response.Headers.Location).Distinct().Count(),  Is.EqualTo(1),                                             shown);

            }

        }

        #endregion

        #region SeveralIdentifiersRefusedAreSaidOneByOne()

        /// <summary>
        /// An order of several identifiers refused is answered with a
        /// subproblem of each, which names it as the order did - what a client
        /// needs to order again without them (RFC 8555, section 6.7.1; T-S7 of
        /// the PKIConformanceTests) - and with no "identifier" at its top.
        /// </summary>
        [Test]
        public async Task SeveralIdentifiersRefusedAreSaidOneByOne()
        {

            await Started();

            using var http      = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            var       key       = ACMEAccountKey.Generate();
            using var client    = NewClient(key);

            await client.CreateAccountAsync();

            var newOrder        = pki!.ACMEDirectoryAt().Replace("/directory", "/new-order");
            var order           = new JObject(new JProperty("identifiers", new JArray(
                                                  new JObject(new JProperty("type", "dns"), new JProperty("value", "example..org")),
                                                  new JObject(new JProperty("type", "dns"), new JProperty("value", "localhost")),
                                                  new JObject(new JProperty("type", "dns"), new JProperty("value", "-example.org")))));

            var (status, problem, _) = await PostJWS(http, newOrder, order, key, KeyId: client.AccountURL!.ToString());

            var subproblems     = problem?["subproblems"] as JArray;

            Assert.That(status,                     Is.EqualTo(HttpStatusCode.BadRequest),  problem?.ToString());
            Assert.That(problem!.ContainsKey("identifier"), Is.False,                       "no identifier at the top");
            Assert.That(subproblems,                Is.Not.Null,                            problem.ToString());
            Assert.That(subproblems!.Select(subproblem => subproblem["identifier"]?.Value<String>("value")),
                        Is.EqualTo(new[] { "example..org", "-example.org" }),               problem.ToString());
            Assert.That(subproblems.Select(subproblem => subproblem.Value<String>("type")),
                        Has.All.StartWith("urn:ietf:params:acme:error:"),                   problem.ToString());

        }

        #endregion

    }

}
