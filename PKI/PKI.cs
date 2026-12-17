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

using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.ACME.Server;
using org.GraphDefined.Vanaheimr.Norn.NTS;

using cloud.charging.open.protocols.WWCP.Node;
using cloud.charging.open.protocols.WWCP.Node.Logging;
using cloud.charging.open.protocols.WWCP.Node.Certificates;
using cloud.charging.open.protocols.WWCP.Node.Configuration;
using cloud.charging.open.protocols.WWCP.Node.SecureShell;

using cloud.charging.open.PKI.CommandLine;
using cloud.charging.open.PKI.Enrollment;
using cloud.charging.open.PKI.Issuance;
using cloud.charging.open.PKI.Revocation;

#endregion

namespace cloud.charging.open.PKI
{

    /// <summary>
    /// One public key infrastructure: a WWCP node that makes the X.509
    /// certificates every other program of this family is known by - root
    /// CAs, sub-CAs, and certificates for servers and clients below them -
    /// with its JSON API at "/api" and its web interface at "/".
    /// </summary>
    /// <remarks>
    /// <para>
    /// The web interface is a bundle of HTML, CSS and JavaScript built by
    /// webpack from Frontend/ and embedded into this assembly, so that the PKI
    /// is one file to deploy and needs nothing installed beside it. The
    /// browser and the PKI talk over the JSON API and one Server-Sent Events
    /// stream; nothing is rendered on the server.
    /// </para>
    /// <para>
    /// What is the PKI's own is its store of certificates - see
    /// <see cref="PKIStore"/> - and what makes more of them: a root CA, a
    /// sub-CA below a CA, a certificate for a server or a client with a key
    /// made here, and one for the key of a certificate signing request, such
    /// as a charging station sends when it wants a new client certificate for
    /// its CSMS. What every program of this family has - the sign-in, the name
    /// servers, the time servers, the certificates they are held to, the SSH
    /// server and the log - is the node below.
    /// </para>
    /// </remarks>
    public partial class PKI : WWCPNode
    {

        #region Data

        /// <summary>
        /// The manifest resource prefix of the embedded frontend bundle
        /// (see the EmbedFrontend target of PKI.csproj).
        /// </summary>
        public const            String    HTTPRoot         = "cloud.charging.open.PKI.HTTPRoot.";

        /// <summary>
        /// The directory the certificates of the PKI live in, beside the
        /// configuration file, unless another is given.
        /// </summary>
        public const            String    DefaultPKIDirectory  = "pki";

        /// <summary>
        /// The TCP port the web interface listens on, unless another is given.
        /// </summary>
        /// <remarks>
        /// Clear of the ports of its siblings - the vehicle's 2347, the
        /// station's 2348, the local controller's 2350, the CSMS's 2351, the
        /// gateway's 2353 and the e-mobility provider's and the hub's above it
        /// - so that the PKI started on the same bench as everything it makes
        /// certificates for does not fight any of them over a port.
        /// </remarks>
        public static new readonly  IPPort    DefaultHTTPPort  = IPPort.Parse(2360);

        /// <summary>
        /// What kind of node a PKI is.
        /// </summary>
        /// <remarks>
        /// "PKI" after "OpenChargingCloud" in the Server header,
        /// "pki-2026-10-09.log" for a day's log file, and "PKI" as the
        /// organization its accounts are in - which a first start writes into
        /// the accounts file and every start after it reads back, so it is the
        /// one that must never change.
        /// </remarks>
        public static readonly      NodeKind  PKIKind          = new (
                                                                     Name:           "PKI",
                                                                     Tag:            "pki",
                                                                     Product:        "PKI",
                                                                     Organization:   "PKI",
                                                                     LogFilePrefix:  "pki"
                                                                 );

        /// <summary>
        /// The kinds of certificate the node's own store keeps: the four of
        /// TLS, the identity its web interface shows over HTTPS, and none of
        /// the seven of ISO 15118, which are a vehicle's.
        /// </summary>
        /// <remarks>
        /// The roots a time server or a name server of this PKI may chain to
        /// where the machine knows no root of theirs, and the certificates they
        /// present, kept to hold them to by their fingerprints. Not the
        /// certificates the PKI makes: those are in a store of their own, see
        /// <see cref="Store"/>.
        ///
        /// The TLS server identity is what the web interface, the JSON API and
        /// the sign-in show where the "web" section says "tls": { "certificate":
        /// "store" }, or --https - kept from the start, so that
        /// --import-certificate tlsServerIdentity=&lt;file&gt; puts it in at the
        /// same start that asks for it.
        /// </remarks>
        public static readonly      IReadOnlyList<CertificateKind>  CertificateKinds  = [ .. CertificateKindExtensions.TLS, CertificateKind.TLSServerIdentity ];

        /// <summary>
        /// The section of the configuration file that is the PKI's own:
        /// { "publicURL": "http://pki.example.org" }.
        /// </summary>
        public const                String    ConfigSection    = "pki";

        /// <summary>
        /// How often the PKI looks whether a CRL or an OCSP responder is due.
        /// </summary>
        public static readonly      TimeSpan  RevocationCheck  = TimeSpan.FromHours(1);

        private readonly            Object           revocationGate      = new();
        private                     HashSet<String>  revocationProblems  = [];
        private                     Timer?           revocationTimer;

        #endregion

        #region Properties

        /// <summary>
        /// The JSON API the browser talks to.
        /// </summary>
        public PKIHTTPAPI  API    { get; }

        /// <summary>
        /// The certificates this PKI made, and what makes more of them.
        /// </summary>
        public PKIStore    Store  { get; }

        /// <summary>
        /// What the EST server at "/.well-known/est" signs - see
        /// <see cref="ESTSettings"/>.
        /// </summary>
        public ESTSettings EST    { get; private set; } = ESTSettings.None;

        /// <summary>
        /// The ACME server at "/acme/directory": Hermod's, signing with the CAs
        /// of this PKI (<see cref="PKIACMEIssuer"/>).
        /// </summary>
        public ACMEServer          ACMEServer     { get; }

        /// <summary>
        /// What the ACME server at "/acme/directory" signs - see
        /// <see cref="ACMESettings"/>.
        /// </summary>
        public ACMEServerSettings  ACME
            => ACMEServer.Settings;

        /// <summary>
        /// The accounts of the ACME server, and its orders.
        /// </summary>
        public ACMEState      ACMEState      { get; }

        /// <summary>
        /// What looks at the challenges of ACME: http-01 and dns-01.
        /// </summary>
        public ACMEValidator  ACMEValidator  { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// One PKI, with its web interface.
        /// </summary>
        /// <param name="HTTPHostname">The address the web interface listens on; 127.0.0.1 by default.</param>
        /// <param name="HTTPPort">The TCP port it listens on; <see cref="DefaultHTTPPort"/> by default.</param>
        /// <param name="HTTPServer">An HTTP server to register within, or null to make one.</param>
        /// <param name="BasePath">What everything of this PKI sits below; the root by default. Something else only where several of these programs share one HTTP server.</param>
        /// <param name="HTTPRootPath">Where the JSON API sits; "/api" below <paramref name="BasePath"/> by default.</param>
        /// <param name="ExtAPI">An HTTPExt API to sign in against, or null for one of this PKI's own. Handing one in is what makes one sign-in open several of these programs at once.</param>
        /// <param name="AccountsPath">The directory the accounts live in between starts.</param>
        /// <param name="ConfigFile">Where the configuration lives between starts: one file, whose sections the node below reads.</param>
        /// <param name="DNSClient">How to resolve names, or null to make a client.</param>
        /// <param name="NTSClient">Where to read the time, or null to make a client.</param>
        /// <param name="Frontend">Where the web interface comes from, or null for the embedded bundle.</param>
        /// <param name="CertificatesPath">The directory the node's own certificate store lives in between starts; what the configuration file says, or "certificates" beside it, by default.</param>
        /// <param name="PKIPath">The directory the certificates this PKI makes live in, with their keys; "pki" beside the configuration file by default.</param>
        /// <param name="Log">Where everything that happens is written, or null to make a log.</param>
        /// <param name="LogToConsole">Whether the log is also written to the console.</param>
        /// <param name="ConsoleLogLevel">How much of it reaches the console.</param>
        /// <param name="LogPath">The directory the log files are written to, or null to write none.</param>
        /// <param name="BridgeDebugLog">Whether what the libraries below write with DebugX is picked up.</param>
        /// <param name="TimeProvider">The clock, or null for the system one.</param>
        /// <param name="SSH">What the program says about serving the command line over SSH; nothing by default - see SSHSettings.</param>
        /// <param name="Web">What the program says of HTTPS and of the reverse proxies in front - --https, --https-cert, --redirect-port and --trusted-proxy - over the "web" section of the configuration file; nothing by default, and then the file alone says it.</param>
        public PKI(IPAddress?            HTTPHostname       = null,
                   IPPort?                HTTPPort           = null,
                   HTTPServer?            HTTPServer         = null,
                   HTTPPath?              BasePath           = null,
                   HTTPPath?              HTTPRootPath       = null,
                   HTTPExtAPI?            ExtAPI             = null,
                   String?                AccountsPath       = null,
                   WWCPConfigFile?        ConfigFile         = null,
                   DNSClient?             DNSClient          = null,
                   NTSClient?             NTSClient          = null,
                   IStaticContentSource?  Frontend           = null,
                   String?                CertificatesPath   = null,
                   String?                PKIPath            = null,
                   EventLog?              Log                = null,
                   Boolean                LogToConsole       = true,
                   LogLevel               ConsoleLogLevel    = LogLevel.Info,
                   String?                LogPath            = null,
                   Boolean                BridgeDebugLog     = true,
                   TimeProvider?          TimeProvider       = null,
                   SSHSettings?           SSH                = null,
                   WebConfiguration?      Web                = null)

            : base(Kind:               PKIKind,
                   Version:            typeof(PKI).Assembly.GetName().Version?.ToString(3) ?? "0.0.0",
                   HTTPPort:           HTTPPort ?? DefaultHTTPPort,
                   HTTPHostname:       HTTPHostname,
                   HTTPServer:         HTTPServer,
                   BasePath:           BasePath,
                   HTTPRootPath:       HTTPRootPath,
                   ExtAPI:             ExtAPI,
                   AccountsPath:       AccountsPath,
                   Resources:          PKIAccess.Resources,
                   RoleDefinitions:    PKIAccess.Roles,
                   ConfigFile:         ConfigFile,
                   DNSClient:          DNSClient,
                   NTSClient:          NTSClient,
                   Frontend:           Frontend ?? new EmbeddedContentSource(HTTPRoot, typeof(PKI).Assembly),
                   CertificatesPath:   CertificatesPath,
                   CertificateKinds:   CertificateKinds,
                   // The WebSocket port of the registration authorities is told
                   // apart from the web interface: a CSMS is shown what a device
                   // PKI issued for it, a browser what a browser believes.
                   CertificateListeners:  [ RAListener ],
                   Log:                Log,
                   LogToConsole:       LogToConsole,
                   ConsoleLogLevel:    ConsoleLogLevel,
                   LogPath:            LogPath,
                   BridgeDebugLog:     BridgeDebugLog,
                   TimeProvider:       TimeProvider,
                   SSH:                SSH,

                   // HTTPS of the PKI's own, or the proxies in front believed:
                   // with --any the sign-in and the private keys it hands out
                   // would otherwise cross the network in the clear - see the
                   // node's "web" section.
                   Web:                Web)

        {

            #region The certificates this PKI made

            // Beside the configuration file rather than below the working
            // directory, for the reason the node's own store is: a PKI that
            // moved when somebody typed "dotnet run" from somewhere else would
            // be a different PKI - with different CAs.
            this.Store = new PKIStore(
                             PKIPath ?? Path.Combine(Path.GetDirectoryName(Path.GetFullPath(this.ConfigFile.Path)) ?? ".", DefaultPKIDirectory),
                             this.TimeProvider
                         );

            foreach (var passedOver in Store.PassedOver)
                this.Log.Warning($"PKI: {passedOver}", "pki", "security");

            Store.OnWarning = warning => this.Log.Warning($"PKI: {warning}", "pki", "security");

            // A broken log stops the PKI from signing: said as loudly as the
            // log can say it.
            if (Store.Transparency.IsBroken)
                this.Log.Error($"The transparency log in '{Store.Transparency.Directory}' is broken, and the PKI signs nothing until it is repaired.",
                               "pki", "security");

            else
                this.Log.Info($"The transparency log of the PKI has {Store.Transparency.Count} certificate(s), " +
                              (Store.Transparency.IsNew && Store.TakenIntoTheLog > 0
                                   ? $"every one of the store's, taken in now that it was made; its id is {Convert.ToBase64String(Store.Transparency.LogId)}."
                                   : $"its id is {Convert.ToBase64String(Store.Transparency.LogId)}."),
                              "pki", "security");

            // What whoever can read the directory can sign as: every CA whose
            // key has no password.
            var caKeys       = Store.Find().Where(certificate => certificate.Profile.IsCA() && certificate.HasPrivateKey).ToList();
            var unprotected  = caKeys.Count(certificate => !certificate.KeyEncrypted);

            this.Log.Info($"The PKI keeps {Store.Count} certificate(s) in '{Store.Directory}'. " +
                          (caKeys.Count == 0
                               ? "It has the private key of no CA yet."
                               : unprotected == 0
                                     ? $"The private keys of its {caKeys.Count} CA(s) all have a password."
                                     : $"The private key of {unprotected} of its {caKeys.Count} CA(s) has no password: whoever can read that directory can sign as {(unprotected == 1 ? "that CA" : "each of them")}."),
                          "pki", "security");

            #endregion

            #region Where a certificate's revocation is asked about

            // The address the PKI is reached at, from the "pki" section: what
            // every certificate made below a CA names as where its CRL and its
            // OCSP responder are.
            this.ConfigFile.TryLoadDocument(out var document, out _);

            if (document is not null &&
                document[ConfigSection] is JObject section &&
                section.Value<String>("publicURL") is String publicURL)
            {
                if (RevocationAddresses.TryParse(publicURL, this.HTTPRootPath.ToString(), out var addresses, out var addressError))
                    Store.Addresses = addresses;
                else
                    this.Log.Warning($"PKI: the \"publicURL\" of the \"{ConfigSection}\" section of '{this.ConfigFile.Path}' was passed over: {addressError}", "pki", "configuration");
            }

            this.Log.Info(Store.Addresses is RevocationAddresses known
                              ? $"Certificates made below a CA name {known.CRL("<ca>")} as their CRL and {known.OCSP} as their OCSP responder."
                              : $"Certificates made below a CA name no CRL and no OCSP responder: the \"{ConfigSection}\" section of the configuration file gives no \"publicURL\" the PKI is reached at.",
                          "pki", "security");

            RefreshRevocation();

            #endregion

            #region What EST signs

            if (document?[ConfigSection] is JObject estSection)
            {
                if (ESTSettings.TryParse(estSection["est"], out var est, out var estError, Store.Get))
                    ApplyEST(est);
                else
                    this.Log.Warning($"PKI: the \"est\" of the \"{ConfigSection}\" section of '{this.ConfigFile.Path}' was passed over, and EST signs nothing: {estError}", "pki", "est", "configuration");
            }

            this.Log.Info(EST.Enabled
                              ? $"EST at {ESTPathAt()} signs CSRs{(EST.Default is null ? "" : " without a label")}{(EST.Labels.Count > 0 ? $"{(EST.Default is null ? "" : " and")} at the label(s) {String.Join(", ", EST.Labels.Keys.Select(label => $"'{label}'"))}" : "")}" +
                                (EST.TLSClientCertificates
                                     ? HTTPS ? ", and asks for a TLS client certificate to renew." : "; it asks for no TLS client certificate, since the PKI speaks no HTTPS of its own."
                                     : ".") +
                                (EST.ServerKeyGeneration ? " It makes keys for whoever asks serverkeygen over HTTPS." : "")
                              : $"EST at {ESTPathAt()} signs nothing: the \"{ConfigSection}\" section of the configuration file names no CA for it.",
                          "pki", "est");

            #endregion

            #region What ACME signs, and for whom

            this.ACMEState      = new ACMEState(Path.Combine(Store.Directory, "acme", "accounts.json"), this.TimeProvider);
            this.ACMEValidator  = new ACMEValidator(this.DNSClient, ACMEUserAgent);
            this.ACMEServer     = new ACMEServer(new PKIACMEIssuer(this),
                                                 ACMEState,
                                                 ACMEValidator,
                                                 Path:     PKIHTTPAPI.ACMEPath,
                                                 Root:     request => $"{(ReachedOverHTTPS(request) ? "https" : "http")}://{ProxyHostOf(request) ?? request.Host.ToString()}",
                                                 Website:  WebInterfaceURL.ToString(),
                                                 Logger:   LogOfACME);

            if (ACMEState.LoadError is String acmeLoadError)
                this.Log.Error($"PKI: {acmeLoadError} - ACME opens no account and signs nothing for the accounts it had until it is repaired.", "pki", "acme");

            if (document?[ConfigSection] is JObject acmeSection)
            {
                if (ACMESettings.TryParse(acmeSection["acme"], out var acme, out var acmeError) &&
                    TryACMEBelow(acme, out acmeError))
                {
                    ACMEServer.Settings = acme;
                }
                else
                    this.Log.Warning($"PKI: the \"acme\" of the \"{ConfigSection}\" section of '{this.ConfigFile.Path}' was passed over, and ACME signs nothing: {acmeError}", "pki", "acme", "configuration");
            }

            this.Log.Info(ACME.Enabled
                              ? $"ACME at {ACMEDirectoryAt()} signs certificates{(ACME.Default is null ? "" : " by default")}" +
                                $"{(ACME.Profiles.Count > 0 ? $"{(ACME.Default is null ? "" : " and")} as the profile(s) {String.Join(", ", ACME.Profiles.Keys.Select(profile => $"'{profile}'"))}" : "")}" +
                                (ACME.AllowedNames.Count == 0 ? " for every name proven" : $" for {String.Join(", ", ACME.AllowedNames)}") +
                                $" by {String.Join(" or ", ACME.Challenges)}" +
                                (ACME.ExternalAccountRequired ? ", to accounts opened with a key of the PKI only" : "") +
                                $"; it has {ACMEState.Accounts().Count(account => account.Status == "valid")} account(s)."
                              : $"ACME at {ACMEDirectoryAt()} signs nothing: the \"{ConfigSection}\" section of the configuration file names no CA for it.",
                          "pki", "acme");

            if (ACME.OpenToEverybody)
                this.Log.Warning($"PKI: {ACMESettings.OpenToEverybodyWarning}", "pki", "acme", "security");

            #endregion

            #region The JSON API

            this.Log.Info(
                OwnsExtAPI
                    ? $"The accounts of this PKI are in '{this.ExtAPI.DatabaseFileName}', its HTTPExt API at '{this.ExtAPI.RootPath}'."
                    : $"This PKI signs in against accounts it shares, at '{this.ExtAPI.RootPath}'.",
                "web", "http"
            );

            // The JSON API at "/api", beside the web interface the node below
            // has already put at "/". The more specific of the two, so that an
            // unknown /api path never reaches the single-page-application
            // stub.
            this.API = new PKIHTTPAPI(
                           HTTPServer:  this.HTTPServer,
                           PKI:         this,
                           ExtAPI:      this.ExtAPI,
                           Log:         this.Log,
                           APIPath:     this.HTTPRootPath,
                           Version:     Version
                       );

            #endregion

            #region The registration authorities that connect over a WebSocket or over SSH

            // Nothing listens yet: the node starts its stream server before
            // OnListening. See PKI.RegistrationAuthorities.cs.
            BuildRAServer();

            #endregion

            #region What somebody signed in over SSH gets

            // A PKI's command line, with its commands beside the node's -
            // whichever program runs this PKI, not only the program PKICLI.
            // Before the node starts, as the node asks; a program with a
            // command line of its own sets another after this.
            CommandLines = (terminal, caller) => new PKICLI(this, terminal, caller);

            #endregion

        }

        #endregion


        #region (protected override) OnStarted()

        /// <summary>
        /// What a PKI says once it is up: where its API is.
        /// </summary>
        protected override Task OnStarted()
        {

            Log.Info($"The JSON API is at {APIURL}v1/status", "web", "http");

            revocationTimer = new Timer(_ => RefreshRevocation(), null, RevocationCheck, RevocationCheck);

            return Task.CompletedTask;

        }

        #endregion

        #region (protected override) OnStopping()

        protected override async Task OnStopping()
        {

            if (revocationTimer is not null)
                await revocationTimer.DisposeAsync();

            revocationTimer = null;

            await base.OnStopping();

        }

        #endregion

        #region (public override) DisposeAsync()

        /// <summary>
        /// Stop the PKI and release the keys of its store and the HTTP client
        /// of its ACME validator once the HTTP server no longer serves requests.
        /// </summary>
        public override async ValueTask DisposeAsync()
        {

            try
            {
                await base.DisposeAsync();
            }
            finally
            {
                ACMEValidator.Dispose();
                Store.Dispose();
            }

        }

        #endregion


        #region RefreshRevocation()

        /// <summary>
        /// Sign anew what is due of the CRLs and the OCSP responders, and say
        /// in the log what needs somebody - each thing once, until it changes.
        /// </summary>
        public void RefreshRevocation()
        {

            lock (revocationGate)
            {

                IReadOnlyList<String> problems;

                try
                {
                    problems = Store.RefreshRevocation();
                }
                catch (Exception e)
                {
                    Log.Error($"PKI: the CRLs and OCSP responders could not be looked at: {e.Message}", "pki", "security");
                    return;
                }

                foreach (var problem in problems.Where(problem => !revocationProblems.Contains(problem)))
                    Log.Warning($"PKI: {problem}", "pki", "security");

                revocationProblems = [.. problems];

            }

        }

        #endregion

        #region TrySetEST(Settings, out Error)

        /// <summary>
        /// What the EST server signs from now on - kept in the "est" of the "pki"
        /// section of the configuration file.
        /// </summary>
        /// <remarks>
        /// A CA that is not one of this PKI is refused; one whose key has a
        /// password, or is not here, is taken, and signs nothing over EST until
        /// that changes - which the JSON API says beside it. Below a CA of ISO
        /// 15118, EST signs what that CA signs, a SECC certificate below one
        /// of V2G, and nothing of X.509; below a CA of X.509, nothing of ISO
        /// 15118.
        /// </remarks>
        public Boolean TrySetEST(ESTSettings                       Settings,
                                 [NotNullWhen(false)] out String?  Error)
        {

            ESTProfile? @default = null;

            if (Settings.Default is not null &&
                !TryESTBelow(Settings.Default, "without a label", out @default, out Error))
            {
                return false;
            }

            var labels = new Dictionary<String, ESTProfile>(StringComparer.Ordinal);

            foreach (var label in Settings.Labels)
            {

                if (!TryESTBelow(label.Value, $"at the label '{label.Key}'", out var profile, out Error))
                    return false;

                labels[label.Key] = profile;

            }

            Settings = Settings with { Default = @default, Labels = labels };

            if (!ConfigFile.TryMergeSection(ConfigSection, new JObject(new JProperty("est", Settings.ToJSON())), out Error))
                return false;

            ApplyEST(Settings);
            return true;

        }

        /// <summary>
        /// What EST signs below its CA, as that CA has it: of ISO 15118 below
        /// a CA of ISO 15118 - of the domain it says, or of the one that CA
        /// signs where it says none - and of X.509 below every other.
        /// </summary>
        private Boolean TryESTBelow(ESTProfile                                Profile,
                                    String                                    Where,
                                    [NotNullWhen(true)]  out ESTProfile?      Resolved,
                                    [NotNullWhen(false)] out String?          Error)
        {

            Resolved = null;

            if (Store.Get(Profile.IssuerId) is not IssuedCertificate ca || !ca.Profile.IsCA())
            {
                Error = $"There is no CA '{Profile.IssuerId}' in this PKI to sign over EST.";
                return false;
            }

            if (ca.V2G is not V2GDomain issuerDomain)
            {

                Error = Profile.V2G is null
                            ? null
                            : $"EST {Where} signs no {Profile.InWords} below '{ca.CommonName}', which is a CA of X.509 and not of ISO 15118.";

                Resolved = Error is null ? Profile : null;
                return Error is null;

            }

            var domain = Profile.V2G ?? ISO15118.LeafDomainBelow(issuerDomain);

            if (!ISO15118.IsAllowed(Profile.Profile, domain, out Error) ||
                !ISO15118.MaySignBelow(ca, issuerDomain, Profile.Profile, domain, out Error))
            {
                Error = $"EST {Where}: {Error}";
                return false;
            }

            Resolved = Profile with { V2G = domain };
            return true;

        }

        /// <summary>
        /// The settings of EST taken - and a TLS client certificate asked for,
        /// or not any more, by the HTTPS server of the PKI's own.
        /// </summary>
        /// <remarks>
        /// Asked for and never demanded: the handshake takes whatever certificate
        /// comes, or none, and EST judges it for what it renews. A browser that
        /// has certificates of its own may ask which one to show.
        /// </remarks>
        private void ApplyEST(ESTSettings Settings)
        {

            EST = Settings;

            if (HTTPS)
                HTTPServer.ClientCertificateValidator = Settings.TLSClientCertificates
                                                            ? (sender, certificate, chain, server, errors) => TLSValidationResult.Success()
                                                            : null;

        }

        /// <summary>
        /// Where the EST server is, as a client would be pointed at it.
        /// </summary>
        public String ESTPathAt()

            => new Uri(WebInterfaceURL.ToString()).GetLeftPart(UriPartial.Authority) + PKIHTTPAPI.ESTPath;

        #endregion

        #region TrySetACME(Settings, out Error)

        /// <summary>
        /// What the ACME server signs from now on - kept in the "acme" of the
        /// "pki" section of the configuration file.
        /// </summary>
        /// <remarks>
        /// A CA that is not one of this PKI is refused, and so is one of ISO
        /// 15118, whose certificates have no names to prove; one whose key has
        /// a password, or is not here, is taken, and signs nothing over ACME
        /// until that changes - which the JSON API says beside it.
        /// </remarks>
        public Boolean TrySetACME(ACMEServerSettings                Settings,
                                  [NotNullWhen(false)] out String?  Error)
        {

            if (!TryACMEBelow(Settings, out Error))
                return false;

            if (!ConfigFile.TryMergeSection(ConfigSection, new JObject(new JProperty("acme", Settings.ToJSON())), out Error))
                return false;

            ACMEServer.Settings = Settings;
            return true;

        }

        /// <summary>
        /// Whether every CA the settings name is one of this PKI ACME may sign
        /// with: a CA of X.509.
        /// </summary>
        private Boolean TryACMEBelow(ACMEServerSettings                Settings,
                                     [NotNullWhen(false)] out String?  Error)
        {

            foreach (var (where, profile) in new[] { ("by default", Settings.Default) }.
                                                 Concat(Settings.Profiles.Select(named => ($"as the profile '{named.Key}'", (ACMEServerProfile?) named.Value))))
            {

                if (profile is null)
                    continue;

                if (Store.Get(profile.Issuer) is not IssuedCertificate ca || !ca.Profile.IsCA())
                {
                    Error = $"There is no CA '{profile.Issuer}' in this PKI to sign over ACME {where}.";
                    return false;
                }

                if (ca.V2G is not null)
                {
                    Error = $"ACME {where} signs no certificate below '{ca.CommonName}', which is a CA of ISO 15118: its certificates have no names to prove.";
                    return false;
                }

            }

            Error = null;
            return true;

        }

        /// <summary>
        /// Where the directory of the ACME server is, as a client would be
        /// pointed at it.
        /// </summary>
        public String ACMEDirectoryAt()

            => new Uri(WebInterfaceURL.ToString()).GetLeftPart(UriPartial.Authority) + PKIHTTPAPI.ACMEPath + "/directory";

        /// <summary>
        /// How the validator of ACME introduces itself to the servers it asks
        /// for the challenges.
        /// </summary>
        public const String ACMEUserAgent = "OpenChargingCloud-PKI-ACME/1.0";

        /// <summary>
        /// A line of the ACME server's log, in the PKI's log.
        /// </summary>
        private void LogOfACME(ACMEServerLogLevel  Level,
                               String              Message,
                               String[]            Tags)
        {

            String[] tags = [ "pki", .. Tags ];

            switch (Level)
            {
                case ACMEServerLogLevel.Error:    Log.Error  (Message, tags); break;
                case ACMEServerLogLevel.Warning:  Log.Warning(Message, tags); break;
                case ACMEServerLogLevel.Notice:   Log.Notice (Message, tags); break;
                default:                          Log.Info   (Message, tags); break;
            }

        }

        #endregion

        #region WhyNoUnattendedSigning(IssuerId, Protocol)

        /// <summary>
        /// Why the given CA signs nothing over EST or ACME - which sign without
        /// anybody there to give a password - or null where it does.
        /// </summary>
        public String? WhyNoUnattendedSigning(String  IssuerId,
                                              String  Protocol)
        {

            var ca = Store.Get(IssuerId);

            if (ca is null || !ca.Profile.IsCA())
                return "It is no CA of this PKI.";

            if (!ca.HasPrivateKey)
                return "Its private key is not in this PKI.";

            if (ca.KeyEncrypted)
                return $"Its private key has a password, and {Protocol} signs without anybody there to give it.";

            var status = ca.StatusAt(TimeProvider.GetUtcNow());

            return status == "valid"
                       ? null
                       : $"It is {status}.";

        }

        #endregion

        #region TrySetPublicURL(PublicURL, out Error)

        /// <summary>
        /// The address the PKI is reached at, which every certificate made below
        /// a CA from now on names as where its CRL and its OCSP responder are -
        /// or none, null; kept in the "pki" section of the configuration file.
        /// </summary>
        public Boolean TrySetPublicURL(String?                           PublicURL,
                                       [NotNullWhen(false)] out String?  Error)
        {

            RevocationAddresses? addresses = null;

            if (!String.IsNullOrWhiteSpace(PublicURL) &&
                !RevocationAddresses.TryParse(PublicURL, HTTPRootPath.ToString(), out addresses, out Error))
            {
                return false;
            }

            if (!ConfigFile.TryMergeSection(ConfigSection,
                                            addresses is null ? [] : new JObject(new JProperty("publicURL", addresses.PublicURL)),
                                            addresses is null ? [ "publicURL" ] : [],
                                            out Error))
            {
                return false;
            }

            Store.Addresses = addresses;
            Error = null;
            return true;

        }

        #endregion


        #region ConfigurationJSON()

        /// <summary>
        /// What this PKI is, as the Configuration page of the web interface
        /// reads it: what the node below says of itself - the assemblies it was
        /// built from, one line per repository - and on top the PKI and its
        /// store.
        /// </summary>
        public override JObject ConfigurationJSON()
        {

            var json = base.ConfigurationJSON();

            var all  = Store.Find();

            // First, because it is the card the page leads with.
            json.AddFirst(new JProperty("pki",        new JObject(
                              new JProperty("version",        Version),
                              new JProperty("createdAt",      CreatedAt.ToString("o")),
                              new JProperty("machine",        Environment.MachineName),
                              new JProperty("runtime",        Environment.Version.ToString()),
                              new JProperty("os",             Environment.OSVersion.ToString())
                          )));

            json.Property("pki")!.AddAfterSelf(new JProperty("store", new JObject(
                              new JProperty("directory",      Store.Directory),
                              new JProperty("rootCAs",        all.Count(certificate => certificate.Profile == CertificateProfile.RootCA)),
                              new JProperty("subCAs",         all.Count(certificate => certificate.Profile == CertificateProfile.SubCA)),
                              new JProperty("servers",        all.Count(certificate => certificate.Profile == CertificateProfile.Server)),
                              new JProperty("clients",        all.Count(certificate => certificate.Profile == CertificateProfile.Client)),
                              new JProperty("keys",           all.Count(certificate => certificate.HasPrivateKey)),
                              new JProperty("keysWithPassword",
                                                              all.Count(certificate => certificate.HasPrivateKey && certificate.KeyEncrypted)),
                              new JProperty("transparencyLog",
                                                              Store.Transparency.IsBroken
                                                                  ? "broken"
                                                                  : $"{Store.Transparency.Count} certificate(s)"),
                              new JProperty("revoked",        Store.Revoked().Count),
                              new JProperty("publicURL",      Store.Addresses?.PublicURL)
                          )));

            return json;

        }

        #endregion

    }

}
