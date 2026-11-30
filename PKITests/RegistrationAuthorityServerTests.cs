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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using cloud.charging.open.protocols.WWCP.Node.PKI;
using cloud.charging.open.protocols.WWCP.Node.Streams;
using cloud.charging.open.protocols.WWCP.Node.TestKit;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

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
        private String WriteDown(String Password)
        {

            Assert.That(pki!.WebSocketLogins.TrySetPasswordAuthentication(User_Id.Parse(Login), Password, null, I18NString.Create("tests"), out var error),
                        Is.True, error);

            Assert.That(pki.Connections.TryAddConnection(I18NString.Create("The CSMS, a registration authority"),
                                                         URL.Parse($"ws://127.0.0.1:{raPort}/{Login}"),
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

    }

}
