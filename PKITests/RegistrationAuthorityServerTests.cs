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

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.PKI;
using cloud.charging.open.protocols.WWCP.Node.Streams;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using cloud.charging.open.PKI.Enrollment;
using cloud.charging.open.PKI.Issuance;
using cloud.charging.open.PKI.Revocation;

#endregion

namespace cloud.charging.open.PKI.Tests
{

    /// <summary>
    /// The WebSocket port of the registration authorities, as the stream server
    /// of WWCP_Node serves it: a registration authority written down and signed
    /// in asks the PKI over its lines of JSON and is answered; one that is not
    /// written down is not let in; and the port stops with the PKI.
    /// </summary>
    public class RegistrationAuthorityServerTests
    {

        #region Data

        private const String  Login     = "csms-01";

        private String  directory  = "";
        private PKI?    pki;
        private UInt16  raPort;

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {
            directory = Path.Combine(Path.GetTempPath(), "pki-ras-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);
        }

        [TearDown]
        public async Task TearDown()
        {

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

        private PKI PKIFrom()
        {

            var port  = TestPorts.Free();
            raPort    = TestPorts.Free().ToUInt16();
            var file  = Path.Combine(directory, WWCPConfigFile.DefaultFileName);

            File.WriteAllText(file, $$"""
                                      {
                                        "nts":             { "groups": { "legal": { "enabled": false } } },
                                        "webSocketServer": { "enabled": true, "address": "127.0.0.1", "port": {{raPort}} }
                                      }
                                      """);

            pki       = new PKI(
                            HTTPPort:        port,
                            AccountsPath:    Path.Combine(directory, "accounts"),
                            ConfigFile:      new WWCPConfigFile(file),
                            LogToConsole:    false,
                            BridgeDebugLog:  false
                        );

            return pki;

        }

        /// <summary>
        /// The registration authority written down, inbound, with a login of the
        /// given password: the id of its connection.
        /// </summary>
        private String WriteDown(String Password, String Name = Login)
        {

            Assert.That(pki!.WebSocketLogins.TrySetPasswordAuthentication(User_Id.Parse(Name), Password, null, I18NString.Create("tests"), out var error),
                        Is.True, error);

            Assert.That(pki.Connections.TryAddConnection(I18NString.Create($"The CSMS '{Name}', a registration authority"),
                                                         URL.Parse($"ws://127.0.0.1:{raPort}/{Name}"),
                                                         "RegistrationAuthority", true, null, null,
                                                         out var inbound, out error,
                                                         Inbound: true),
                        Is.True, error);

            return inbound!;

        }

        private async Task<(StreamWebSocketClient Client, HTTPResponse Response)> ConnectAs(String Name, String Password)
        {

            var client = new StreamWebSocketClient(
                             URL.Parse($"ws://127.0.0.1:{raPort}/{Name}"),
                             PKIWireNames.Subprotocol,
                             HTTPBasicAuthentication.Create(Name, Password),
                             null,
                             null,
                             null,
                             null,
                             null,
                             null,
                             TextLines: true
                         );

            var (_, response) = await client.Connect();

            return (client, response);

        }

        private static async Task<Boolean> Until(Func<Boolean> Condition)
        {

            var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(10);

            while (!Condition())
            {

                if (DateTimeOffset.UtcNow > deadline)
                    return false;

                await Task.Delay(TimeSpan.FromMilliseconds(25));

            }

            return true;

        }

        #endregion


        #region ARegistrationAuthorityIsAnswered()

        /// <summary>
        /// A registration authority written down and signed in with its password
        /// is let in, is connected while it is in, and asks the PKI over its
        /// lines of JSON - the status of a certificate the PKI does not know,
        /// answered "unknown".
        /// </summary>
        [Test]
        public async Task ARegistrationAuthorityIsAnswered()
        {

            await TestPorts.StartedOnFreshPorts(PKIFrom);

            Assert.That(pki!.RAServerRunning, Is.True, "the WebSocket server of the PKI is switched on in the file");

            var password = "a-long-password-" + Guid.NewGuid().ToString("N");
            var inbound  = WriteDown(password);

            var (client, response) = await ConnectAs(Login, password);

            await using (client)
            {

                Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

                await using var channel = new PKIMessageChannel(client.Stream);

                var answer = GetCertificateStatusResponse.Parse(
                                 await channel.Request(
                                     PKIActions.GetCertificateStatus,
                                     new GetCertificateStatusRequest(CertificateId: new String('a', 64)).ToJSON()
                                 )
                             );

                Assert.Multiple(() => {
                    Assert.That(answer.Status,             Is.EqualTo(PKIStatus.Accepted));
                    Assert.That(answer.CertificateStatus,  Is.EqualTo("unknown"));
                });

                Assert.That(await Until(() => pki.RALoginsIn.Contains(Login)), Is.True, "the registration authority is not said to be in");

                Assert.That(pki.ConnectionStates.GetValueOrDefault(inbound)?.Status, Is.EqualTo(ConnectionStatus.Connected));

            }

            Assert.That(await Until(() => pki.ConnectionStates.GetValueOrDefault(inbound)?.Status == ConnectionStatus.Waiting),
                        Is.True, "the registration authority left, and is not waited for again");

            Assert.That(pki.RALoginsIn, Is.Empty);

        }

        #endregion

        #region WhoIsNotWrittenDownIsNotLetIn()

        /// <summary>
        /// A login that no connection of a registration authority comes under
        /// is not let in, whatever password it has.
        /// </summary>
        [Test]
        public async Task WhoIsNotWrittenDownIsNotLetIn()
        {

            await TestPorts.StartedOnFreshPorts(PKIFrom);

            var password = "a-long-password-" + Guid.NewGuid().ToString("N");

            Assert.That(pki!.WebSocketLogins.TrySetPasswordAuthentication(User_Id.Parse("stranger"), password, null, I18NString.Create("tests"), out var error),
                        Is.True, error);

            var (client, response) = await ConnectAs("stranger", password);

            await using (client)
            {
                Assert.That(response.HTTPStatusCode, Is.Not.EqualTo(HTTPStatusCode.SwitchingProtocols));
                Assert.That(pki.RALoginsIn, Is.Empty);
            }

        }

        #endregion

        #region ThePortStopsWithThePKI()

        /// <summary>
        /// The WebSocket port of the registration authorities stops listening
        /// when the PKI stops.
        /// </summary>
        [Test]
        public async Task ThePortStopsWithThePKI()
        {

            await TestPorts.StartedOnFreshPorts(PKIFrom);

            Assert.That(pki!.RAServerRunning, Is.True);

            await pki.DisposeAsync();

            Assert.That(pki.RAServerRunning, Is.False);

            pki = null;

        }

        #endregion

        #region ARegistrationAuthoritySignsAndRevokesItsOwnCertificatesOnly()

        /// <summary>
        /// A registration authority signs a CSR at a configured EST label,
        /// fetches the CA chain, CRL and OCSP status, and revokes certificates
        /// it had signed itself - while another registration authority is
        /// refused when trying to revoke them.
        /// </summary>
        [Test]
        public async Task ARegistrationAuthoritySignsAndRevokesItsOwnCertificatesOnly()
        {

            await TestPorts.StartedOnFreshPorts(PKIFrom);

            Assert.That(pki!.Store.TryCreateRootCA(new SubjectName("RA Root CA"), KeyAlgorithm.ECC_P256, 365, null, null, "test",
                                                   out var root, out var error, out _), Is.True, error);
            Assert.That(pki.Store.TryIssue(root!.Id, null, CertificateProfile.SubCA, new SubjectName("RA Sub-CA"), KeyAlgorithm.ECC_P256, 180, [], 0, null, "test",
                                           out var sub, out error, out _), Is.True, error);

            var est = new ESTSettings(null, new Dictionary<String, ESTProfile> {
                          ["stations"] = new ESTProfile(sub!.Id, CertificateProfile.Client, 30)
                      }, false, false);
            Assert.That(pki.TrySetEST(est, out error), Is.True, error);

            var pw1 = "first-ra-password-"  + Guid.NewGuid().ToString("N");
            var pw2 = "second-ra-password-" + Guid.NewGuid().ToString("N");
            WriteDown(pw1, "csms-01");
            WriteDown(pw2, "csms-02");

            using var stationKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var csr              = new CertificateRequest("CN=CS-0001", stationKey, HashAlgorithmName.SHA256).CreateSigningRequestPem();

            var (client1, response1) = await ConnectAs("csms-01", pw1);
            var (client2, response2) = await ConnectAs("csms-02", pw2);

            await using (client1)
            await using (client2)
            {

                Assert.That(response1.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
                Assert.That(response2.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

                await using var channel1 = new PKIMessageChannel(client1.Stream);
                await using var channel2 = new PKIMessageChannel(client2.Stream);

                // 1. CA chain at label
                var caCerts = GetCACertificatesResponse.Parse(
                                  await channel1.Request(PKIActions.GetCACertificates,
                                                         new GetCACertificatesRequest("stations").ToJSON()));

                Assert.Multiple(() => {
                    Assert.That(caCerts.Status,           Is.EqualTo(PKIStatus.Accepted));
                    Assert.That(caCerts.CertificateChain, Does.Contain("BEGIN CERTIFICATE"));
                });

                // 2. Unknown label and invalid CSR are rejected
                var unknownLabel = SignCertificateResponse.Parse(
                                       await channel1.Request(PKIActions.SignCertificate,
                                                              new SignCertificateRequest(csr, "unknown-label").ToJSON()));

                var invalidCSR   = SignCertificateResponse.Parse(
                                       await channel1.Request(PKIActions.SignCertificate,
                                                              new SignCertificateRequest("not-a-csr", "stations").ToJSON()));

                Assert.Multiple(() => {
                    Assert.That(unknownLabel.Status,           Is.EqualTo(PKIStatus.Rejected));
                    Assert.That(unknownLabel.StatusInfo?.ReasonCode, Is.EqualTo("UnknownLabel"));
                    Assert.That(invalidCSR.Status,             Is.EqualTo(PKIStatus.Rejected));
                    Assert.That(invalidCSR.StatusInfo?.ReasonCode, Is.EqualTo("InvalidCSR"));
                });

                // 3. Sign a valid CSR as csms-01
                var signed = SignCertificateResponse.Parse(
                                 await channel1.Request(PKIActions.SignCertificate,
                                                        new SignCertificateRequest(csr, "stations").ToJSON()));

                Assert.Multiple(() => {
                    Assert.That(signed.Status,           Is.EqualTo(PKIStatus.Accepted));
                    Assert.That(signed.CertificateId,    Is.Not.Null.And.Not.Empty);
                    Assert.That(signed.CertificateChain, Does.Contain("BEGIN CERTIFICATE"));
                });

                var issued = pki.Store.Get(signed.CertificateId!)!;
                Assert.That(issued.CreatedBy, Is.EqualTo(PKI.CreatedByPrefix + "csms-01"));

                // 4. csms-02 must NOT be allowed to revoke csms-01's certificate
                var crossRevoke = RevokeCertificateResponse.Parse(
                                      await channel2.Request(PKIActions.RevokeCertificate,
                                                             new RevokeCertificateRequest(CertificateId: issued.Id, Reason: "superseded").ToJSON()));

                Assert.Multiple(() => {
                    Assert.That(crossRevoke.Status,                 Is.EqualTo(PKIStatus.Rejected));
                    Assert.That(crossRevoke.StatusInfo?.ReasonCode, Is.EqualTo("NotYours"));
                });

                var stillValid = GetCertificateStatusResponse.Parse(
                                     await channel2.Request(PKIActions.GetCertificateStatus,
                                                            new GetCertificateStatusRequest(CertificateId: issued.Id).ToJSON()));
                Assert.That(stillValid.CertificateStatus, Is.EqualTo("valid"));

                // 5. csms-01 revokes its own certificate, and CRL + OCSP reflect it
                var ownRevoke = RevokeCertificateResponse.Parse(
                                    await channel1.Request(PKIActions.RevokeCertificate,
                                                           new RevokeCertificateRequest(CertificateId: issued.Id, Reason: "superseded").ToJSON()));
                Assert.That(ownRevoke.Status, Is.EqualTo(PKIStatus.Accepted));

                var nowRevoked = GetCertificateStatusResponse.Parse(
                                     await channel1.Request(PKIActions.GetCertificateStatus,
                                                            new GetCertificateStatusRequest(CertificateId: issued.Id).ToJSON()));
                Assert.Multiple(() => {
                    Assert.That(nowRevoked.Status,            Is.EqualTo(PKIStatus.Accepted));
                    Assert.That(nowRevoked.CertificateStatus, Is.EqualTo("revoked"));
                    Assert.That(nowRevoked.RevocationReason,  Is.EqualTo("superseded"));
                });

                var crlResponse = GetCRLResponse.Parse(
                                      await channel1.Request(PKIActions.GetCRL,
                                                             new GetCRLRequest(Label: "stations").ToJSON()));
                Assert.Multiple(() => {
                    Assert.That(crlResponse.Status, Is.EqualTo(PKIStatus.Accepted));
                    Assert.That(crlResponse.CRL,    Does.Contain("BEGIN X509 CRL"));
                });

                using var subCert = pki.Store.Load(sub.Id)!;
                var ocspAnswer    = GetOCSPResponseResponse.Parse(
                                        await channel1.Request(PKIActions.GetOCSPResponse,
                                                               new GetOCSPResponseRequest(Convert.ToBase64String(OCSP.Request(subCert, [ issued.SerialNumber ]))).ToJSON()));

                Assert.That(ocspAnswer.Status, Is.EqualTo(PKIStatus.Accepted));
                Assert.That(OCSP.TryParseResponse(ocspAnswer.DER!, out var parsedOCSP, out var ocspError), Is.True, ocspError);
                Assert.That(parsedOCSP!.Responses.Single().Status, Is.EqualTo(OCSPCertStatus.Revoked));

            }

        }

        #endregion

    }

}
