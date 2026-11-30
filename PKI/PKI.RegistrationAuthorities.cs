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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;

using cloud.charging.open.protocols.WWCP.Node;
using cloud.charging.open.protocols.WWCP.Node.PKI;
using cloud.charging.open.protocols.WWCP.Node.Logins;
using cloud.charging.open.protocols.WWCP.Node.Serving;
using cloud.charging.open.protocols.WWCP.Node.Streams;
using cloud.charging.open.protocols.WWCP.Node.Connections;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;

using cloud.charging.open.PKI.Issuance;
using cloud.charging.open.PKI.Enrollment;
using cloud.charging.open.PKI.Revocation;

using ConnectionType = cloud.charging.open.protocols.WWCP.Node.Connections.ConnectionType;

#endregion

namespace cloud.charging.open.PKI
{

    /// <summary>
    /// The registration authorities of this PKI - a CSMS, say - that connect
    /// over a WebSocket of the messages of a PKI, on a port of its own, or over
    /// the SSH subsystem of those messages of the node's SSH server, to have the
    /// CSR of a charging station signed, and to ask what this PKI knows of its
    /// certificates.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>The port, the door and the subsystem are the node's</b>: a stream
    /// server of WWCP_Node (<see cref="StreamServer"/>), its stream a line of
    /// JSON per text message. What connects is written down as a connection of
    /// the type "RegistrationAuthority", one the other end makes, in the store
    /// of connections beside the configuration file; nothing that is not
    /// written down gets in, whatever it signs in with. Who signs in is decided
    /// by the node's checks and logins: a password, a one-time password, a TLS
    /// client certificate of a chain this PKI accepts or the key pin of one -
    /// and over SSH a password, a one-time password bound to the session or an
    /// SSH key. A login of a registration authority over SSH gets the subsystem
    /// of the messages, and nothing else: no command line.
    /// </para>
    /// <para>
    /// <b>What it may sign is what EST signs</b>: a CSR is signed at the label of
    /// EST the request names - or without one - below the CA, as the profile and
    /// for as long as the "est" of the "pki" section says, and nothing is signed
    /// where it says nothing. A certificate is revoked by the registration
    /// authority that had it signed, by no other; what is valid, what is
    /// revoked, the CA certificates and the CRLs every one of them may ask.
    /// </para>
    /// </remarks>
    public partial class PKI
    {

        #region Data

        /// <summary>
        /// The listener of the WebSocket port of the messages of a PKI, as the
        /// node's certificate store names it: what a registration authority
        /// connecting to it is shown.
        /// </summary>
        public const String RAListener = "ra";

        /// <summary>
        /// What the messages of a PKI are called where the node says something
        /// of them, over SSH as well.
        /// </summary>
        public const String PKIOverSSHLabel = "PKI";

        /// <summary>
        /// What a certificate signed for a registration authority says it was
        /// created by, before the login: "ra:csms-01". What it may revoke is what
        /// says its own login.
        /// </summary>
        public const String CreatedByPrefix = "ra:";

        /// <summary>
        /// The TCP port a registration authority connects to, unless another is given.
        /// </summary>
        /// <remarks>
        /// Beyond the ports the other OpenChargingCloud boxes use - a smartphone
        /// 2346, a vehicle 2347, a station 2348 to 2350, a CSMS 2351 and 2352, a
        /// gateway 2353 and 2354, an EMSP 2355 and 2359, a roaming hub 2356, an
        /// energy meter 2357, a grid operator 2358 and 2363, the web interface of
        /// this PKI 2360, a time server 2361 and a name server 2362 - which are
        /// tried out on the same bench: the next one nobody has.
        /// </remarks>
        public static readonly IPPort                DefaultRAServerPort  = IPPort.Parse(2364);

        /// <summary>
        /// What the door of the WebSocket port calls the port and who comes to it.
        /// </summary>
        public static readonly WebSocketSignInWords  RAWords              = new () {
                                                                                Port         = "the WebSocket port of the PKI",
                                                                                Who          = "A registration authority",
                                                                                PinnedLogin  = "a registration authority",
                                                                                Realm        = "PKI",
                                                                                Tags         = [ "pki", "ra" ],
                                                                                InboundTags  = [ "pki", "ra" ]
                                                                            };

        #endregion

        #region Properties

        /// <summary>
        /// The stream server of the messages of a PKI: the WebSocket port and
        /// the SSH subsystem the registration authorities connect to.
        /// </summary>
        public StreamServer                RAStreamServer          { get; private set; } = default!;

        /// <summary>
        /// Which registration authorities may sign in over a WebSocket or over SSH, and with what.
        /// </summary>
        public WebSocketLogins             WebSocketLogins
            => RAStreamServer.Logins;

        /// <summary>
        /// Which chains the certificate of a registration authority connecting
        /// over the WebSocket port of the PKI may lead to.
        /// </summary>
        public ClientTrustStore            ClientTrust
            => RAStreamServer.ClientTrust;

        /// <summary>
        /// Who comes in at the WebSocket port of the PKI: the sign-in checks of its door.
        /// </summary>
        public WebSocketSignIns            RASignIns
            => RAStreamServer.SignIns;

        /// <summary>
        /// What the WebSocket port of the PKI presents, out of the node's store:
        /// the listener "ra".
        /// </summary>
        public ListenerCertificate         RAServerCertificate
            => RAStreamServer.ServerCertificate;

        /// <summary>
        /// What the WebSocket server of the PKI is configured as, with every
        /// field filled in.
        /// </summary>
        public MessageServerConfiguration  RAServerSettings
            => RAStreamServer.Settings;

        /// <summary>
        /// The WebSocket server of the PKI.
        /// </summary>
        public StreamWebSocketServer       RAServer
            => RAStreamServer.Server;

        /// <summary>
        /// Whether the WebSocket server of the PKI is listening right now.
        /// </summary>
        public Boolean                     RAServerRunning
            => RAStreamServer.Running;

        /// <summary>
        /// Whether the WebSocket port of the PKI speaks TLS, as decided when it started.
        /// </summary>
        public Boolean                     RAServerTLS
            => RAStreamServer.TLS;

        /// <summary>
        /// Whether the messages of a PKI are served over SSH right now.
        /// </summary>
        public Boolean                     PKIOverSSHServed
            => RAStreamServer.OverSSHServed;

        /// <summary>
        /// The logins in over a WebSocket or over SSH now.
        /// </summary>
        public IReadOnlyList<String>       RALoginsIn
            => RAStreamServer.LoginsIn;

        #endregion


        #region (private) BuildRAServer()

        /// <summary>
        /// The store of who connects as a registration authority over a
        /// WebSocket or over SSH, and the stream server of the messages of a
        /// PKI. Nothing listens yet: the node starts it before OnListening and
        /// stops it after OnStopping.
        /// </summary>
        private void BuildRAServer()
        {

            // A registration authority, and nothing else: it connects, and this
            // PKI connects to nothing.
            UseConnections(
                new ConnectionRules {
                    Types                  = [ ConnectionType.RegistrationAuthority ],
                    Outbound               = false,
                    OCPP1_6                = false,
                    NamesTheNodeItLeadsTo  = false
                },
                $"pki@{Environment.MachineName}",
                "pki"
            );

            RAStreamServer = AddStreamServer(
                                 new StreamServerProtocol(
                                     Name:          PKIOverSSHLabel,
                                     Version:       ProtocolVersion.PKI,
                                     Subprotocols:  [ PKIWireNames.Subprotocol ],
                                     SshSubsystem:  PKIWireNames.SshSubsystem,
                                     Serve:         ServeRegistrationAuthority,
                                     TextLines:     true
                                 ),
                                 new MessageServerSetup(
                                     Configuration:   ReadTheRAServer(),
                                     DefaultTCPPort:  DefaultRAServerPort,
                                     Listener:        RAListener,
                                     LoginNoun:       "registration authority",
                                     Words:           RAWords,
                                     LogTags:         [ "pki", "ra" ]
                                 )
                             );

        }

        #endregion

        #region (private) ReadTheRAServer()

        /// <summary>
        /// The "webSocketServer" section of the configuration file, as it is when
        /// the PKI starts.
        /// </summary>
        /// <exception cref="InvalidOperationException">When the section says something this PKI cannot do.</exception>
        private MessageServerConfiguration? ReadTheRAServer()
        {

            if (!ConfigFile.TryLoadDocument(out var document, out _) ||
                document[MessageServerConfiguration.DefaultSectionName] is not JToken section ||
                section.Type == JTokenType.Null)
                return null;

            if (section is not JObject json)
                throw new InvalidOperationException($"'{ConfigFile.Path}': '{MessageServerConfiguration.DefaultSectionName}' must be an object: the WebSocket server of the PKI.");

            if (!MessageServerConfiguration.TryParse(json, MessageServerConfiguration.DefaultSectionName, out var configuration, out var error))
                throw new InvalidOperationException($"'{ConfigFile.Path}': {error}");

            return configuration;

        }

        #endregion

        #region (private) ServeRegistrationAuthority(Connection, CancellationToken)

        /// <summary>
        /// Answer the messages of a PKI over the stream of lines of a
        /// registration authority - let in by the stream server as the
        /// connection it came in as - until it ends.
        /// </summary>
        private async Task ServeRegistrationAuthority(StreamConnection   Connection,
                                                      CancellationToken  CancellationToken)
        {

            await using var channel = new PKIMessageChannel(
                                          Connection.Stream,
                                          (action, payload, cancellationToken) => Answer(Connection.Connection, Connection.Login, action, payload)
                                      );

            await channel.Ended.WaitAsync(CancellationToken);

        }

        #endregion


        #region (private) Answer(Entry, Login, Action, Payload)

        /// <summary>
        /// The answer to one request of a registration authority.
        /// </summary>
        private Task<JObject> Answer(ConnectionEntry  Entry,
                                     User_Id          Login,
                                     String           Action,
                                     JObject          Payload)
        {

            // Switched off since it came in: asked nothing more.
            if (Connections.Connections.FirstOrDefault(entry => entry.Id == Entry.Id) is not ConnectionEntry now || !now.AutoConnect)
                throw new PKIException(PKIErrorCodes.SecurityError, $"'{Login}' is no registration authority of this {NodeNoun} any more.");

            return Task.FromResult(Action switch {
                       PKIActions.SignCertificate       => SignCertificate     (Login, SignCertificateRequest.     Parse(Payload)).ToJSON(),
                       PKIActions.GetCACertificates     => GetCACertificates   (       GetCACertificatesRequest.   Parse(Payload)).ToJSON(),
                       PKIActions.GetCertificateStatus  => GetCertificateStatus(       GetCertificateStatusRequest.Parse(Payload)).ToJSON(),
                       PKIActions.GetCRL                => GetCRL              (       GetCRLRequest.              Parse(Payload)).ToJSON(),
                       PKIActions.RevokeCertificate     => RevokeCertificate   (Login, RevokeCertificateRequest.   Parse(Payload)).ToJSON(),
                       PKIActions.GetOCSPResponse       => GetOCSPResponse     (       GetOCSPResponseRequest.     Parse(Payload)).ToJSON(),
                       _                                => throw new PKIException(PKIErrorCodes.NotImplemented, $"'{Action}' is nothing a PKI is asked: {String.Join(", ", PKIActions.All)}.")
                   });

        }

        #endregion

        #region (private) SignCertificate(Login, Request)

        private SignCertificateResponse SignCertificate(User_Id                 Login,
                                                        SignCertificateRequest  Request)
        {

            var at = Request.Label is null ? "without a label" : $"at the label '{Request.Label}'";

            if (EST.For(Request.Label) is not ESTProfile profile)
                return new SignCertificateResponse(PKIStatus.Rejected,
                                                   StatusInfo: new PKIStatusInfo("UnknownLabel", $"This PKI signs nothing {at}."));

            if (!PKIStore.TryInspectCSR(Request.CSR, out var inspection, out var error))
                return new SignCertificateResponse(PKIStatus.Rejected, StatusInfo: new PKIStatusInfo("InvalidCSR", error));

            if (!inspection.SignatureValid)
                return new SignCertificateResponse(PKIStatus.Rejected, StatusInfo: new PKIStatusInfo("InvalidCSR", "The signature of the CSR does not hold."));

            if (!Store.TryIssueFromCSR(profile.IssuerId, null, profile.Profile, Request.CSR, profile.ValidDays, [], true, null, CreatedByPrefix + Login,
                                       out var certificate, out error, out var notSaved, profile.V2G))
            {

                Log.Warning($"PKI: the registration authority '{Login}' asked to sign the CSR of '{inspection.Subject}' {at}, which was refused: {error}", "pki", "ra", "security");

                return new SignCertificateResponse(PKIStatus.Rejected,
                                                   StatusInfo: new PKIStatusInfo(notSaved ? "NotSaved" : "NotSigned", error));

            }

            Log.Notice($"PKI: the registration authority '{Login}' had the {certificate.InWords} '{certificate.CommonName}' ({certificate.Id}) signed " +
                       $"below '{Store.Get(profile.IssuerId)?.CommonName}' {at}, valid until {certificate.NotAfter:u}.",
                       "pki", "ra", "security");

            return new SignCertificateResponse(PKIStatus.Accepted,
                                               Store.ChainPEM(certificate.Id),
                                               certificate.Id);

        }

        #endregion

        #region (private) GetCACertificates(Request)

        private GetCACertificatesResponse GetCACertificates(GetCACertificatesRequest Request)
        {

            if (EST.For(Request.Label) is not ESTProfile profile)
                return new GetCACertificatesResponse(PKIStatus.Rejected,
                                                     StatusInfo: new PKIStatusInfo("UnknownLabel", $"This PKI signs nothing {(Request.Label is null ? "without a label" : $"at the label '{Request.Label}'")}."));

            var pem = String.Concat(Store.Chain(profile.IssuerId).Select(certificate => Store.CertificatePEM(certificate.Id)?.TrimEnd() + "\n"));

            return new GetCACertificatesResponse(PKIStatus.Accepted, pem);

        }

        #endregion

        #region (private) GetCertificateStatus(Request)

        private GetCertificateStatusResponse GetCertificateStatus(GetCertificateStatusRequest Request)
        {

            if (CertificateNamed(Request.CertificateId, Request.SerialNumber) is not IssuedCertificate certificate)
                return new GetCertificateStatusResponse(PKIStatus.Accepted, "unknown");

            var revocation = Store.RevocationOf(certificate.Id);

            return new GetCertificateStatusResponse(PKIStatus.Accepted,
                                                    revocation is not null ? "revoked" : certificate.StatusAt(TimeProvider.GetUtcNow()),
                                                    certificate.Id,
                                                    revocation?.RevokedAt,
                                                    revocation is null ? null : RevocationReasons.AsText(revocation.Reason));

        }

        #endregion

        #region (private) GetOCSPResponse(Request)

        /// <summary>
        /// What the OCSP responder of the PKI answers to the request, as it
        /// answers over HTTP: signed by the responder of the one CA it asks
        /// about. Rejected, with the unsigned answer, where it asks about no
        /// CA of this PKI or is no OCSP request.
        /// </summary>
        private GetOCSPResponseResponse GetOCSPResponse(GetOCSPResponseRequest Request)
        {

            var answer = Store.AnswerOCSP(Request.DER);
            var status = OCSP.TryParseResponse(answer, out var read, out _) ? read.Status : OCSPResponseStatus.InternalError;

            return status switch {
                       OCSPResponseStatus.Unauthorized      => new GetOCSPResponseResponse(PKIStatus.Rejected, Convert.ToBase64String(answer), new PKIStatusInfo("UnknownCA",          "The OCSP request asks about no CA of this PKI.")),
                       OCSPResponseStatus.MalformedRequest  => new GetOCSPResponseResponse(PKIStatus.Rejected, Convert.ToBase64String(answer), new PKIStatusInfo("InvalidOCSPRequest", "That is no OCSP request.")),
                       _                                    => new GetOCSPResponseResponse(PKIStatus.Accepted, Convert.ToBase64String(answer))
                   };

        }

        #endregion

        #region (private) GetCRL(Request)

        private GetCRLResponse GetCRL(GetCRLRequest Request)
        {

            var issuerId = Request.IssuerId is not null
                               ? PKIStore.Normalized(Request.IssuerId)
                               : EST.For(Request.Label)?.IssuerId;

            if (issuerId is null || Store.Get(issuerId) is not IssuedCertificate ca || !ca.Profile.IsCA())
                return new GetCRLResponse(PKIStatus.Rejected,
                                          StatusInfo: new PKIStatusInfo("UnknownCA", Request.IssuerId is not null
                                                                                         ? $"There is no CA '{Request.IssuerId}' in this PKI."
                                                                                         : $"This PKI signs nothing {(Request.Label is null ? "without a label" : $"at the label '{Request.Label}'")}."));

            if (Store.CRL(ca.Id) is not Byte[] crl)
                return new GetCRLResponse(PKIStatus.Rejected, IssuerId: ca.Id,
                                          StatusInfo: new PKIStatusInfo("NoCRL", $"The CA '{ca.CommonName}' has no CRL yet."));

            return new GetCRLResponse(PKIStatus.Accepted, new String(PemEncoding.Write("X509 CRL", crl)) + "\n", ca.Id);

        }

        #endregion

        #region (private) RevokeCertificate(Login, Request)

        private RevokeCertificateResponse RevokeCertificate(User_Id                   Login,
                                                            RevokeCertificateRequest  Request)
        {

            if (!RevocationReasons.TryParse(Request.Reason, out var reason))
                return new RevokeCertificateResponse(PKIStatus.Rejected,
                                                     new PKIStatusInfo("UnknownReason", $"'{Request.Reason}' is no reason of RFC 5280 a certificate is revoked for here: {String.Join(", ", RevocationReasons.All.Select(RevocationReasons.AsText))}."));

            if (CertificateNamed(Request.CertificateId, Request.SerialNumber) is not IssuedCertificate certificate)
                return new RevokeCertificateResponse(PKIStatus.Rejected, new PKIStatusInfo("NotFound", "There is no certificate of that name in this PKI."));

            // What it had signed, and nothing else: one CSMS revokes no station
            // of another, and none of what the people of the PKI signed.
            if (certificate.CreatedBy != CreatedByPrefix + Login)
            {

                Log.Warning($"PKI: the registration authority '{Login}' asked to revoke the {certificate.InWords} '{certificate.CommonName}' ({certificate.Id}), which it had not had signed.",
                            "pki", "ra", "security");

                return new RevokeCertificateResponse(PKIStatus.Rejected,
                                                     new PKIStatusInfo("NotYours", $"The {certificate.InWords} '{certificate.CommonName}' was not signed for '{Login}': it revokes only what it had signed."));

            }

            if (!Store.TryRevoke(certificate.Id, reason.Value, null, CreatedByPrefix + Login, out _, out var error, out var warning, out _, out var notSaved))
                return new RevokeCertificateResponse(PKIStatus.Rejected, new PKIStatusInfo(notSaved ? "NotSaved" : "NotRevoked", error));

            Log.Notice($"PKI: the registration authority '{Login}' revoked the {certificate.InWords} '{certificate.CommonName}' ({certificate.Id}) for {RevocationReasons.AsText(reason.Value)}." +
                       (warning is null ? "" : $" {warning}"),
                       "pki", "ra", "security");

            return new RevokeCertificateResponse(PKIStatus.Accepted,
                                                 warning is null ? null : new PKIStatusInfo("Warning", warning));

        }

        #endregion

        #region (private) CertificateNamed(CertificateId, SerialNumber)

        /// <summary>
        /// The certificate of this PKI of the given SHA-256 fingerprint, or of
        /// the given serial number - or null.
        /// </summary>
        private IssuedCertificate? CertificateNamed(String?  CertificateId,
                                                    String?  SerialNumber)
        {

            if (CertificateId is not null)
                return Store.Get(PKIStore.Normalized(CertificateId));

            if (SerialNumber is null)
                return null;

            var serial = RevocationReasons.NormalizedSerial(SerialNumber);

            return Store.Find().FirstOrDefault(certificate => RevocationReasons.NormalizedSerial(certificate.SerialNumber) == serial);

        }

        #endregion

    }

}
