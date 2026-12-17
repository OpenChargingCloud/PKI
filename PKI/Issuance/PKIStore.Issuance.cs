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
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using cloud.charging.open.PKI.Revocation;
using cloud.charging.open.PKI.Transparency;

#endregion

namespace cloud.charging.open.PKI.Issuance
{

    public sealed partial class PKIStore
    {

        #region TryCreateRootCA(...)

        /// <summary>
        /// A new root CA: a new key, and a certificate it signed itself.
        /// </summary>
        /// <param name="Subject">Who it is.</param>
        /// <param name="KeyAlgorithm">What kind of key it is made with.</param>
        /// <param name="ValidDays">For how many days from now it holds.</param>
        /// <param name="PathLength">How many sub-CAs may stand below it, one below the other; null for any number.</param>
        /// <param name="KeyPassword">The password its key is encrypted with; null to keep it unencrypted.</param>
        /// <param name="CreatedBy">Who asked for it.</param>
        /// <param name="V2G">The domain of a root CA of ISO 15118 - V2G, MO or OEM; null for none of ISO 15118.</param>
        /// <param name="V2GVersion">The edition of ISO 15118 ("15118-2" or "15118-20"); null infers 15118-20 for secp521r1/Ed448 and 15118-2 otherwise.</param>
        public Boolean TryCreateRootCA(SubjectName                                   Subject,
                                       KeyAlgorithm                                  KeyAlgorithm,
                                       Int32                                         ValidDays,
                                       Int32?                                        PathLength,
                                       String?                                       KeyPassword,
                                       String?                                       CreatedBy,
                                       [NotNullWhen(true)]  out IssuedCertificate?   Certificate,
                                       [NotNullWhen(false)] out String?              Error,
                                       out Boolean                                   NotSaved,
                                       V2GDomain?                                    V2G         = null,
                                       ISO15118Version?                              V2GVersion  = null)
        {

            Certificate  = null;
            NotSaved     = false;

            var version  = ResolveISO15118Version(V2G, V2GVersion, issuer: null, KeyAlgorithm);

            if (!ValidityIsFine(ValidDays, out Error) ||
                !PathLengthIsFine(PathLength, out Error) ||
                !KeyPasswordIsFine(KeyPassword, out Error) ||
                !ISO15118IsFine(CertificateProfile.RootCA, V2G, version, KeyAlgorithm, out Error) ||
                !TrySubjectOf(Subject.ToX500(), V2G, out var subject, out Error))
            {
                return false;
            }

            using var key          = KeyAlgorithm.NewSigningKey();
            var publicKey          = key.CreatePublicKey();
            var now                = timeProvider.GetUtcNow();
            var extensions         = BuildExtensions(CertificateProfile.RootCA, publicKey, PathLength, [], issuer: null, IssuerId: null, V2G, version);

            using var certificate  = CreateSignedCertificate(subject,
                                                             subject,
                                                             publicKey,
                                                             key,
                                                             extensions,
                                                             now - ClockSkew,
                                                             now.AddDays(ValidDays),
                                                             NewSerialNumber());

            if (!FitsISO15118(certificate, V2G, version, out Error) ||
                !TryKeep(certificate, key, KeyPassword, CertificateProfile.RootCA, null, PathLength, false, CreatedBy, V2G, version, out Certificate, out Error, out NotSaved))
            {
                return false;
            }

            // Its key is open now, and may not be again for a while: its CRL
            // and its OCSP responder, while it is.
            Warn(KeepRevocationFresh(Certificate, certificate, key, ForceCRL: true, Validity: null));

            return true;

        }

        #endregion

        #region TryIssue(...)

        /// <summary>
        /// A new certificate below a CA of this store, with a new key: a
        /// sub-CA, or a certificate for a server or a client.
        /// </summary>
        /// <param name="IssuerId">The CA that signs it.</param>
        /// <param name="IssuerKeyPassword">The password of the CA's key, where it has one.</param>
        /// <param name="Profile">A sub-CA, a server or a client.</param>
        /// <param name="Subject">Who it is about.</param>
        /// <param name="KeyAlgorithm">What kind of key it is made with.</param>
        /// <param name="ValidDays">For how many days from now it holds; no longer than its CA.</param>
        /// <param name="AlternativeNames">The other names it is valid for - a server's host names and addresses.</param>
        /// <param name="PathLength">For a sub-CA: how many sub-CAs may stand below it; null for as many as its CA allows.</param>
        /// <param name="KeyPassword">The password its new key is encrypted with; null to keep it unencrypted.</param>
        /// <param name="CreatedBy">Who asked for it.</param>
        /// <param name="V2G">The domain of a certificate of ISO 15118; null for none of ISO 15118.</param>
        /// <param name="V2GVersion">The edition of ISO 15118; null inherits the issuer's edition.</param>
        public Boolean TryIssue(String                                        IssuerId,
                                String?                                       IssuerKeyPassword,
                                CertificateProfile                            Profile,
                                SubjectName                                   Subject,
                                KeyAlgorithm                                  KeyAlgorithm,
                                Int32                                         ValidDays,
                                IReadOnlyList<String>                         AlternativeNames,
                                Int32?                                        PathLength,
                                String?                                       KeyPassword,
                                String?                                       CreatedBy,
                                [NotNullWhen(true)]  out IssuedCertificate?   Certificate,
                                [NotNullWhen(false)] out String?              Error,
                                out Boolean                                   NotSaved,
                                V2GDomain?                                    V2G         = null,
                                ISO15118Version?                              V2GVersion  = null)
        {

            Certificate  = null;
            NotSaved     = false;

            if (Profile == CertificateProfile.RootCA)
            {
                Error = "A root CA signs itself; it is made as one, not below a CA.";
                return false;
            }

            var version = ResolveISO15118Version(V2G, V2GVersion, Get(IssuerId), KeyAlgorithm);

            if (!KeyPasswordIsFine(KeyPassword, out Error) ||
                !ISO15118IsFine(Profile, V2G, version, KeyAlgorithm, out Error) ||
                !NoNamesInISO15118(V2G, AlternativeNames, out Error) ||
                !TrySubjectOf(Subject.ToX500(), V2G, out var subject, out Error))
            {
                return false;
            }

            using var key = KeyAlgorithm.NewSigningKey();

            return TrySign(IssuerId, IssuerKeyPassword, Profile, subject, Subject.CommonName, key.CreatePublicKey(), key, KeyPassword,
                           ValidDays, V2G is null ? WithHostName(Profile, Subject.CommonName, AlternativeNames) : [], PathLength, false, CreatedBy, V2G, version,
                           out Certificate, out Error, out NotSaved);

        }

        #endregion

        #region TryIssueFromCSR(...)

        /// <summary>
        /// A new certificate below a CA of this store for the key of a
        /// certificate signing request: who it is about is what the request
        /// says, what it may be used for is what the profile says, whatever
        /// the request asked for.
        /// </summary>
        /// <remarks>
        /// The extensions a request asks for are not taken over, but for its
        /// alternative names, where <paramref name="TakeAlternativeNames"/>
        /// says so: a request that asks to be a CA, or to sign code, is
        /// signed as what the person signing it chose, and nothing more. That
        /// is the difference between a PKI and a signing oracle.
        /// </remarks>
        /// <param name="IssuerId">The CA that signs it.</param>
        /// <param name="IssuerKeyPassword">The password of the CA's key, where it has one.</param>
        /// <param name="Profile">A sub-CA, a server or a client.</param>
        /// <param name="CSR">The request, as PEM - or as Base64 of its DER.</param>
        /// <param name="ValidDays">For how many days from now it holds; no longer than its CA.</param>
        /// <param name="AlternativeNames">Other names it is valid for, beside those taken from the request.</param>
        /// <param name="TakeAlternativeNames">Whether the names the request asks for are taken over.</param>
        /// <param name="PathLength">For a sub-CA: how many sub-CAs may stand below it.</param>
        /// <param name="CreatedBy">Who asked for it.</param>
        /// <param name="V2G">The domain of a certificate of ISO 15118 - whose subject is given its DomainComponent where it has none, and which takes no alternative names; null for none of ISO 15118.</param>
        /// <param name="V2GVersion">The edition of ISO 15118; null inherits the issuer's edition.</param>
        public Boolean TryIssueFromCSR(String                                        IssuerId,
                                       String?                                       IssuerKeyPassword,
                                       CertificateProfile                            Profile,
                                       String                                        CSR,
                                       Int32                                         ValidDays,
                                       IReadOnlyList<String>                         AlternativeNames,
                                       Boolean                                       TakeAlternativeNames,
                                       Int32?                                        PathLength,
                                       String?                                       CreatedBy,
                                       [NotNullWhen(true)]  out IssuedCertificate?   Certificate,
                                       [NotNullWhen(false)] out String?              Error,
                                       out Boolean                                   NotSaved,
                                       V2GDomain?                                    V2G         = null,
                                       ISO15118Version?                              V2GVersion  = null)
        {

            Certificate  = null;
            NotSaved     = false;

            if (Profile == CertificateProfile.RootCA)
            {
                Error = "A root CA signs itself; a CSR is signed as a sub-CA, a server or a client.";
                return false;
            }

            if (!TryLoadCSR(CSR, out var request, out Error))
                return false;

            if (KeyAlgorithm.Of(request.PublicKey) is not KeyAlgorithm keyAlgorithm)
            {
                Error = $"The CSR is for a key of {KeyAlgorithm.Describe(request.PublicKey)}, which this PKI does not sign: " +
                        $"{String.Join(", ", KeyAlgorithm.All.Select(algorithm => algorithm.Name))}.";
                return false;
            }

            var version = ResolveISO15118Version(V2G, V2GVersion, Get(IssuerId), keyAlgorithm);

            if (!ISO15118IsFine(Profile, V2G, version, keyAlgorithm, out Error) ||
                !NoNamesInISO15118(V2G, AlternativeNames, out Error) ||
                !TrySubjectOf(request.SubjectName, V2G, out var subject, out Error) ||
                !TryNamesOf(request, Profile, AlternativeNames, TakeAlternativeNames && V2G is null, V2G is null, out var commonName, out var names, out Error))
            {
                return false;
            }

            return TrySign(IssuerId, IssuerKeyPassword, Profile, subject, commonName, request.PublicKey, null, null,
                           ValidDays, names, PathLength, true, CreatedBy, V2G, version,
                           out Certificate, out Error, out NotSaved);

        }

        #endregion

        #region TryIssueWithKeyFor(...)

        /// <summary>
        /// A new certificate below a CA of this store for the subject and the
        /// names of a certificate signing request - and a key made here, not
        /// the key of the request: what EST's "serverkeygen" does for whoever
        /// cannot make a key of its own.
        /// </summary>
        /// <remarks>
        /// The key of the request, and its signature, are only what carries
        /// the subject: RFC 7030, section 4.4.1, has them ignored. What kind
        /// of key is made is the kind the request was signed with, where this
        /// PKI makes those - ECC P-256 otherwise. The key made is kept as every
        /// key made here is, unencrypted, and handed back.
        /// </remarks>
        /// <param name="IssuerId">The CA that signs it.</param>
        /// <param name="IssuerKeyPassword">The password of the CA's key, where it has one.</param>
        /// <param name="Profile">A server or a client.</param>
        /// <param name="CSR">The request, as PEM - or as Base64 of its DER.</param>
        /// <param name="ValidDays">For how many days from now it holds; no longer than its CA.</param>
        /// <param name="CreatedBy">Who asked for it.</param>
        /// <param name="PrivateKey">The key made, as PKCS#8 DER.</param>
        /// <param name="V2G">The domain of a certificate of ISO 15118 - whose key follows the edition (secp256r1 for 15118-2, secp521r1 or Ed448 for 15118-20); null for none of ISO 15118.</param>
        /// <param name="V2GVersion">The edition of ISO 15118; null inherits the issuer's edition.</param>
        public Boolean TryIssueWithKeyFor(String                                        IssuerId,
                                          String?                                       IssuerKeyPassword,
                                          CertificateProfile                            Profile,
                                          String                                        CSR,
                                          Int32                                         ValidDays,
                                          String?                                       CreatedBy,
                                          [NotNullWhen(true)]  out IssuedCertificate?   Certificate,
                                          [NotNullWhen(true)]  out Byte[]?              PrivateKey,
                                          [NotNullWhen(false)] out String?              Error,
                                          out Boolean                                   NotSaved,
                                          V2GDomain?                                    V2G         = null,
                                          ISO15118Version?                              V2GVersion  = null)
        {

            Certificate  = null;
            PrivateKey   = null;
            NotSaved     = false;

            if (Profile.IsCA())
            {
                Error = "A key is made here for a server or a client, never for a CA.";
                return false;
            }

            if (!TryLoadCSR(CSR, out var request, out Error, SkipSignature: true) ||
                !TrySubjectOf(request.SubjectName, V2G, out var subject, out Error) ||
                !TryNamesOf(request, Profile, [], V2G is null, V2G is null, out var commonName, out var names, out Error))
            {
                return false;
            }

            var issuer       = Get(IssuerId);
            var csrKey       = KeyAlgorithm.Of(request.PublicKey);
            var version      = V2G is null
                                   ? (ISO15118Version?) null
                                   : V2GVersion ?? issuer?.V2GVersion ?? ISO15118Version.V2;

            KeyAlgorithm keyAlgorithm;

            if (version is ISO15118Version v2gVersion)
            {
                if (csrKey is not null && ISO15118.IsKeyAllowed(v2gVersion, csrKey))
                    keyAlgorithm = csrKey;
                else if (issuer is not null && KeyAlgorithm.TryParse(issuer.KeyAlgorithm, out var issuerAlg) && ISO15118.IsKeyAllowed(v2gVersion, issuerAlg))
                    keyAlgorithm = issuerAlg;
                else
                    keyAlgorithm = ISO15118.DefaultKey(v2gVersion);
            }
            else
                keyAlgorithm = csrKey ?? KeyAlgorithm.ECC_P256;

            if (!ISO15118IsFine(Profile, V2G, version, keyAlgorithm, out Error))
                return false;

            using var key = keyAlgorithm.NewSigningKey();

            if (!TrySign(IssuerId, IssuerKeyPassword, Profile, subject, commonName, key.CreatePublicKey(), key, null,
                         ValidDays, names, null, false, CreatedBy, V2G, version,
                         out Certificate, out Error, out NotSaved))
            {
                return false;
            }

            PrivateKey = key.ExportPkcs8PrivateKey();
            return true;

        }

        #endregion

        #region TryIssueForNames(...)

        /// <summary>
        /// A new certificate below a CA of this store for the key of a
        /// certificate signing request, with the names somebody else proved -
        /// what ACME signs: the common name and the alternative names given,
        /// and nothing else of the request but its key.
        /// </summary>
        /// <remarks>
        /// The subject is the common name alone, whatever the request says
        /// besides: an organization or a country in it was proven by nobody.
        /// The signature of the request must hold - it is what shows that
        /// whoever ordered has the key.
        /// </remarks>
        /// <param name="IssuerId">The CA that signs it.</param>
        /// <param name="Profile">A server or a client.</param>
        /// <param name="CSR">The request, as PEM - or as Base64 of its DER.</param>
        /// <param name="CommonName">The common name of its subject.</param>
        /// <param name="AlternativeNames">The names it is valid for: host names, wildcards among them, and addresses.</param>
        /// <param name="ValidDays">For how many days from now it holds; no longer than its CA.</param>
        /// <param name="CreatedBy">Who asked for it.</param>
        public Boolean TryIssueForNames(String                                        IssuerId,
                                        CertificateProfile                            Profile,
                                        String                                        CSR,
                                        String                                        CommonName,
                                        IReadOnlyList<String>                         AlternativeNames,
                                        Int32                                         ValidDays,
                                        String?                                       CreatedBy,
                                        [NotNullWhen(true)]  out IssuedCertificate?   Certificate,
                                        [NotNullWhen(false)] out String?              Error,
                                        out Boolean                                   NotSaved)
        {

            Certificate  = null;
            NotSaved     = false;

            if (Profile.IsCA())
            {
                Error = "Names proven are signed for a server or a client, never for a CA.";
                return false;
            }

            if (!TryLoadCSR(CSR, out var request, out Error))
                return false;

            if (KeyAlgorithm.Of(request.PublicKey) is null)
            {
                Error = $"The CSR is for a key of {KeyAlgorithm.Describe(request.PublicKey)}, which this PKI does not sign: " +
                        $"{String.Join(", ", KeyAlgorithm.All.Select(algorithm => algorithm.Name))}.";
                return false;
            }

            if (AlternativeNames.Count == 0)
            {
                Error = "A certificate for names proven has at least one.";
                return false;
            }

            foreach (var name in AlternativeNames)
            {
                if (!Issuance.AlternativeNames.IsValid(name, out var why))
                {
                    Error = why;
                    return false;
                }
            }

            X500DistinguishedName subject;

            try
            {
                var builder = new X500DistinguishedNameBuilder();
                builder.AddCommonName(CommonName);
                subject = builder.Build();
            }
            catch (Exception e) when (e is ArgumentException or CryptographicException)
            {
                Error = $"'{CommonName}' is no common name: {e.Message}";
                return false;
            }

            return TrySign(IssuerId, null, Profile, subject, CommonName, request.PublicKey, null, null,
                           ValidDays, AlternativeNames, null, true, CreatedBy, null, null,
                           out Certificate, out Error, out NotSaved);

        }

        #endregion

        #region TryCrossSign(Id, IssuerId, IssuerKeyPassword, ValidDays, CreatedBy, out Certificate, out Error, out NotSaved)

        /// <summary>
        /// A cross certificate of a CA of this store: its subject and its key,
        /// signed by another CA - so that what the CA signed has a chain to
        /// that one's root as well, as Let's Encrypt's ISRG Root X1 was
        /// cross-signed by IdenTrust. The new certificate has no key of its
        /// own here: what is signed is signed by the CA itself.
        /// </summary>
        /// <param name="Id">The CA cross-signed.</param>
        /// <param name="IssuerId">The CA that signs it.</param>
        /// <param name="IssuerKeyPassword">The password of the signing CA's key, where it has one.</param>
        /// <param name="ValidDays">For how many days from now it holds; no longer than the signing CA.</param>
        /// <param name="CreatedBy">Who asked for it.</param>
        public Boolean TryCrossSign(String                                        Id,
                                    String                                        IssuerId,
                                    String?                                       IssuerKeyPassword,
                                    Int32                                         ValidDays,
                                    String?                                       CreatedBy,
                                    [NotNullWhen(true)]  out IssuedCertificate?   Certificate,
                                    [NotNullWhen(false)] out String?              Error,
                                    out Boolean                                   NotSaved)
        {

            Certificate  = null;
            NotSaved     = false;

            var ca = Get(Id);

            if (ca is null || !ca.Profile.IsCA())
            {
                Error = $"There is no CA '{Id}' in this PKI to cross-sign.";
                return false;
            }

            if (Normalized(IssuerId) == ca.Id || Chain(IssuerId).Any(above => above.Id == ca.Id))
            {
                Error = $"A CA is cross-signed by another CA, not by itself or one below it.";
                return false;
            }

            using var x509 = Load(ca.Id);

            if (x509 is null)
            {
                Error = $"The certificate of the CA '{ca.CommonName}' is not in this PKI.";
                return false;
            }

            var constraints = x509.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();

            return TrySign(IssuerId, IssuerKeyPassword, CertificateProfile.SubCA, x509.SubjectName, ca.CommonName, x509.PublicKey, null, null,
                           ValidDays, [], constraints?.HasPathLengthConstraint == true ? constraints.PathLengthConstraint : null, true, CreatedBy, ca.V2G, ca.V2GVersion,
                           out Certificate, out Error, out NotSaved);

        }

        #endregion


        #region (private) TrySign(...)

        /// <summary>
        /// Sign a public key below a CA of this store, as the given profile,
        /// and keep what came out.
        /// </summary>
        private Boolean TrySign(String                                        IssuerId,
                                String?                                       IssuerKeyPassword,
                                CertificateProfile                            Profile,
                                X500DistinguishedName                         Subject,
                                String                                        CommonName,
                                PublicKey                                     PublicKey,
                                SigningKey?                                   PrivateKey,
                                String?                                       KeyPassword,
                                Int32                                         ValidDays,
                                IReadOnlyList<String>                         AlternativeNames,
                                Int32?                                        PathLength,
                                Boolean                                       FromCSR,
                                String?                                       CreatedBy,
                                V2GDomain?                                    V2G,
                                ISO15118Version?                              V2GVersion,
                                [NotNullWhen(true)]  out IssuedCertificate?   Certificate,
                                [NotNullWhen(false)] out String?              Error,
                                out Boolean                                   NotSaved)
        {

            Certificate  = null;
            NotSaved     = false;

            if (!ValidityIsFine(ValidDays, out Error) ||
                !PathLengthIsFine(PathLength, out Error))
            {
                return false;
            }

            var issuer = Get(IssuerId);

            if (issuer is null)
            {
                Error = $"There is no CA '{IssuerId}' in this PKI to sign with.";
                return false;
            }

            if (!issuer.Profile.IsCA())
            {
                Error = $"'{issuer.CommonName}' is a {issuer.InWords}, which signs nothing.";
                return false;
            }

            #region ISO 15118: a chain of it, or none

            ISO15118Version? effectiveVersion = null;

            if (V2G is V2GDomain domain)
            {

                if (issuer.V2G is not V2GDomain issuerDomain)
                {
                    Error = $"A {ISO15118.InWords(Profile, domain)} of ISO 15118 is signed by a CA of ISO 15118; the {issuer.InWords} '{issuer.CommonName}' is none.";
                    return false;
                }

                var issuerVersion = issuer.V2GVersion ?? ISO15118Version.V2;
                effectiveVersion  = V2GVersion ?? issuerVersion;

                if (effectiveVersion != issuerVersion)
                {
                    Error = $"The {issuer.InWords} '{issuer.CommonName}' is a CA of {issuerVersion.DisplayName()}, and signs no {effectiveVersion.Value.DisplayName()} certificate.";
                    return false;
                }

                if (!ISO15118.MaySignBelow(issuer, issuerDomain, Profile, domain, out Error))
                    return false;

                // ISO 15118 has at most two sub-CAs below a root: the first of
                // path length 1, the second of 0.
                if (Profile == CertificateProfile.SubCA)
                {

                    var expected = issuer.Profile == CertificateProfile.RootCA ? 1 : 0;

                    if (PathLength is Int32 given && given != expected)
                    {
                        Error = $"A sub-CA of ISO 15118 below a {(expected == 1 ? "root" : "sub-CA")} has the path length {expected}, not {given}.";
                        return false;
                    }

                    PathLength = expected;

                }

            }

            else if (issuer.V2G is not null)
            {
                Error = $"The {issuer.InWords} '{issuer.CommonName}' is a CA of ISO 15118, and signs certificates of ISO 15118 only.";
                return false;
            }

            #endregion

            var keyPEM = PrivateKeyPEM(issuer.Id);

            if (keyPEM is null)
            {
                Error = $"The private key of the {issuer.Profile.InWords()} '{issuer.CommonName}' is not in this PKI, so it can sign nothing here.";
                return false;
            }

            var now       = timeProvider.GetUtcNow();
            var notAfter  = now.AddDays(ValidDays);

            if (now < issuer.NotBefore || now > issuer.NotAfter)
            {
                Error = $"The {issuer.Profile.InWords()} '{issuer.CommonName}' is valid from {issuer.NotBefore:u} until {issuer.NotAfter:u}, and signs nothing outside that.";
                return false;
            }

            // A certificate that outlives its CA is believed by nobody for the
            // rest of its life, and does not look it: it is said here rather
            // than cut short without a word.
            if (notAfter > issuer.NotAfter)
            {
                Error = $"{ValidDays} days would outlive the {issuer.Profile.InWords()} '{issuer.CommonName}', which holds until {issuer.NotAfter:u} - " +
                        $"at most {(Int32) Math.Floor((issuer.NotAfter - now).TotalDays)} days below it.";
                return false;
            }

            #region What the CA allows below it

            if (Profile == CertificateProfile.SubCA && issuer.PathLength is Int32 allowed)
            {

                if (allowed == 0)
                {
                    Error = $"The {issuer.Profile.InWords()} '{issuer.CommonName}' may sign no CA below it: its path length is 0.";
                    return false;
                }

                if (PathLength is null)
                    PathLength = allowed - 1;

                else if (PathLength > allowed - 1)
                {
                    Error = $"Below the {issuer.Profile.InWords()} '{issuer.CommonName}', whose path length is {allowed}, a sub-CA's path length is at most {allowed - 1}.";
                    return false;
                }

            }

            if (Profile != CertificateProfile.SubCA)
                PathLength = null;

            #endregion

            using var issuerCertificate  = Load(issuer.Id)!;

            if (!TryLoadKey(keyPEM, issuerCertificate.PublicKey, IssuerKeyPassword, out var loadedKey, out var keyError))
            {
                Error = $"The {issuer.Profile.InWords()} '{issuer.CommonName}' signs nothing: {keyError}";
                return false;
            }

            using var issuerKey          = loadedKey;

            var notBefore   = now - ClockSkew;
            var serial      = NewSerialNumber();
            var extensions  = BuildExtensions(Profile, PublicKey, PathLength, AlternativeNames, issuerCertificate, issuer.Id, V2G, effectiveVersion);

            X509Certificate2 signed;

            if (EmbedsSCTs(Profile, V2G))
            {

                #region A precertificate in the log first, and the certificate with its timestamp

                extensions.Add(Precertificate.Poison());

                using var precertificate = CreateSignedCertificate(Subject, issuerCertificate.SubjectName, PublicKey, issuerKey, extensions, notBefore, notAfter, serial);

                extensions.RemoveAt(extensions.Count - 1);

                var chain = ChainCertificates(issuer.Id);

                try
                {

                    // The same request, the same serial and the same validity,
                    // with the timestamp where the poison was: the certificate
                    // the log signed, but for that.
                    if (!Transparency.TryAppendPrecertificate(precertificate,
                                                              chain,
                                                              sct => {
                                                                  extensions.Add(Precertificate.SCTList([ sct ]));
                                                                  return CreateSignedCertificate(Subject, issuerCertificate.SubjectName, PublicKey, issuerKey, extensions, notBefore, notAfter, serial);
                                                              },
                                                              out var withSCT,
                                                              out _,
                                                              out var logError))
                    {
                        NotSaved = true;
                        Error    = $"Nothing was signed: {logError}";
                        return false;
                    }

                    signed = withSCT;

                }
                finally
                {
                    foreach (var one in chain)
                        one.Dispose();
                }

                #endregion

            }

            else
                signed = CreateSignedCertificate(Subject, issuerCertificate.SubjectName, PublicKey, issuerKey, extensions, notBefore, notAfter, serial);

            using var certificate = signed;

            if (!FitsISO15118(certificate, V2G, effectiveVersion, out Error) ||
                !TryKeep(certificate, PrivateKey, KeyPassword, Profile, issuer.Id, PathLength, FromCSR, CreatedBy, V2G, effectiveVersion, out Certificate, out Error, out NotSaved))
            {
                return false;
            }

            // The key of the CA is open, and that of a new sub-CA too: what is
            // due of their CRLs and responders, while they are - for a CA
            // whose key has a password, the only time it is.
            Warn(KeepRevocationFresh(issuer, issuerCertificate, issuerKey, ForceCRL: false, Validity: null));

            if (Profile == CertificateProfile.SubCA && PrivateKey is not null)
                Warn(KeepRevocationFresh(Certificate, certificate, PrivateKey, ForceCRL: true, Validity: null));

            return true;

        }

        #endregion


        #region (private static) The request and its extensions

        /// <summary>
        /// Build and sign a certificate with either .NET's native X.509 stack
        /// (for ECDSA/RSA) or BouncyCastle (whenever either the issuer key or
        /// the subject public key is Ed448).
        /// </summary>
        private static X509Certificate2 CreateSignedCertificate(X500DistinguishedName       Subject,
                                                                X500DistinguishedName       IssuerName,
                                                                PublicKey                   SubjectPublicKey,
                                                                SigningKey                  IssuerKey,
                                                                IEnumerable<X509Extension>  Extensions,
                                                                DateTimeOffset              NotBefore,
                                                                DateTimeOffset              NotAfter,
                                                                Byte[]                      SerialNumber)
        {

            if (IssuerKey.IsEd448 || SubjectPublicKey.Oid.Value == KeyAlgorithm.Ed448OID)
                return BouncyCrypto.CreateCertificate(Subject, IssuerName, SubjectPublicKey, IssuerKey, Extensions, NotBefore, NotAfter, SerialNumber);

            var issuerHash = IssuerKey.NetKey switch {
                                 ECDsa ecdsa => ecdsa.KeySize switch {
                                                    256 => HashAlgorithmName.SHA256,
                                                    384 => HashAlgorithmName.SHA384,
                                                    _   => HashAlgorithmName.SHA512
                                                },
                                 _           => HashAlgorithmName.SHA256
                             };

            var request    = NewRequest(Subject, SubjectPublicKey, issuerHash);

            foreach (var extension in Extensions)
                request.CertificateExtensions.Add(extension);

            return request.Create(IssuerName, GeneratorFor(IssuerKey.NetKey!), NotBefore, NotAfter, SerialNumber);

        }

        /// <summary>
        /// A request for the given key, to be signed with the given hash -
        /// with PKCS#1 padding where the key is RSA, which is what every TLS
        /// stack of a charging station verifies.
        /// </summary>
        private static CertificateRequest NewRequest(X500DistinguishedName  Subject,
                                                     PublicKey              PublicKey,
                                                     HashAlgorithmName      Hash)

            => new (Subject, PublicKey, Hash, IsRSA(PublicKey) ? RSASignaturePadding.Pkcs1 : null);

        private static Boolean IsRSA(PublicKey PublicKey)
        {
            using var rsa = PublicKey.GetRSAPublicKey();
            return rsa is not null;
        }

        /// <summary>
        /// The extensions of a profile: whether it is a CA and how many below
        /// it, what its key may be used for, what it is for in TLS, its other
        /// names, and the identifiers that link it to its key and its CA.
        /// </summary>
        private List<X509Extension> BuildExtensions(CertificateProfile     Profile,
                                                    PublicKey              PublicKey,
                                                    Int32?                 PathLength,
                                                    IReadOnlyList<String>  AlternativeNames,
                                                    X509Certificate2?      issuer,
                                                    String?                IssuerId,
                                                    V2GDomain?             V2G,
                                                    ISO15118Version?       V2GVersion)
        {

            var extensions  = new List<X509Extension>();
            var keyAlg      = KeyAlgorithm.Of(PublicKey);
            var isRSA       = IsRSA(PublicKey);

            #region ISO 15118: what its profiles name, and nothing else

            if (V2G is V2GDomain domain)
            {

                var version = V2GVersion ?? ISO15118Version.V2;

                extensions.Add(new X509BasicConstraintsExtension(Profile.IsCA(), Profile.IsCA() && PathLength is not null, PathLength ?? 0, critical: true));
                extensions.Add(new X509KeyUsageExtension(ISO15118.KeyUsageOf(Profile, domain, keyAlg), critical: true));

                var eku = ISO15118.ExtendedKeyUsageOf(Profile, domain, version);
                if (eku.Count > 0)
                {
                    var oids = new OidCollection();
                    foreach (var oid in eku)
                        oids.Add(oid);
                    extensions.Add(new X509EnhancedKeyUsageExtension(oids, critical: false));
                }

                extensions.Add(BouncyCrypto.SubjectKeyIdentifierOf(PublicKey));

                if (issuer is not null)
                    extensions.Add(BouncyCrypto.AuthorityKeyIdentifierOf(issuer));

                // A root names none; below it, where revocation is asked for -
                // the responder alone, not where its CA is found: every byte
                // counts towards the size limit a certificate has.
                if (issuer is not null && IssuerId is not null && Addresses is RevocationAddresses v2gAddresses)
                {
                    extensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([ v2gAddresses.CRL(IssuerId) ], critical: false));
                    extensions.Add(new X509AuthorityInformationAccessExtension([ v2gAddresses.OCSP ], null, critical: false));
                }

                return extensions;

            }

            #endregion

            if (Profile.IsCA())
            {

                extensions.Add(new X509BasicConstraintsExtension(true, PathLength is not null, PathLength ?? 0, critical: true));
                extensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign |
                                                         X509KeyUsageFlags.CrlSign     |
                                                         X509KeyUsageFlags.DigitalSignature, critical: true));

            }

            else
            {

                extensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: true));

                // A key of RSA may be what a TLS client encrypts the secret
                // with; a key of a curve only ever signs.
                extensions.Add(new X509KeyUsageExtension(isRSA
                                                             ? X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment
                                                             : X509KeyUsageFlags.DigitalSignature, critical: true));

                extensions.Add(new X509EnhancedKeyUsageExtension(
                                   [ Profile == CertificateProfile.Server
                                         ? new Oid("1.3.6.1.5.5.7.3.1", "Server Authentication")
                                         : new Oid("1.3.6.1.5.5.7.3.2", "Client Authentication") ],
                                   critical: false));

            }

            if (Issuance.AlternativeNames.ToExtension(AlternativeNames) is X509Extension names)
                extensions.Add(names);

            extensions.Add(BouncyCrypto.SubjectKeyIdentifierOf(PublicKey));

            if (issuer is not null)
                extensions.Add(BouncyCrypto.AuthorityKeyIdentifierOf(issuer));

            // Where whoever checks it asks whether it was revoked, and finds
            // the CA it was signed by - where the PKI was told the address it
            // is reached at.
            if (issuer is not null && IssuerId is not null && Addresses is RevocationAddresses addresses)
            {
                extensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([ addresses.CRL(IssuerId) ], critical: false));
                extensions.Add(new X509AuthorityInformationAccessExtension([ addresses.OCSP ], [ addresses.CAIssuer(IssuerId) ], critical: false));
            }

            return extensions;

        }

        /// <summary>
        /// What signs with a .NET key: ECDSA, or RSA with PKCS#1 padding.
        /// </summary>
        private static X509SignatureGenerator GeneratorFor(AsymmetricAlgorithm Key)

            => Key switch {
                   ECDsa  ecdsa  => X509SignatureGenerator.CreateForECDsa(ecdsa),
                   RSA    rsa    => X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
                   _             => throw new NotSupportedException($"A key of {Key.GetType().Name} signs nothing here.")
               };

        /// <summary>
        /// A private key from its PEM, of the kind the public key beside it is
        /// - opened with the password where it is encrypted, and said why not
        /// where there is none or it is not the one.
        /// </summary>
        private static Boolean TryLoadKey(String                                  PEM,
                                          PublicKey                               PublicKey,
                                          String?                                 Password,
                                          [NotNullWhen(true)]  out SigningKey?    Key,
                                          [NotNullWhen(false)] out String?        Error)
        {

            Key    = null;
            Error  = null;

            if (PublicKey.Oid.Value == KeyAlgorithm.Ed448OID)
                return BouncyCrypto.TryImportEd448PrivateKeyPem(PEM, Password, out Key, out Error);

            var encrypted = IsEncrypted(PEM);

            if (encrypted && String.IsNullOrEmpty(Password))
            {
                Error = "its private key has a password, and none was given.";
                return false;
            }

            AsymmetricAlgorithm key;

            if (PublicKey.GetECDsaPublicKey() is ECDsa ecdsaPublic)
            {
                ecdsaPublic.Dispose();
                key = ECDsa.Create();
            }
            else
                key = RSA.Create();

            try
            {

                if (encrypted)
                    key.ImportFromEncryptedPem(PEM, Password);
                else
                    key.ImportFromPem(PEM);

                Key = new SigningKey(key);
                return true;

            }
            catch (CryptographicException)
            {

                key.Dispose();

                Error = encrypted
                            ? "the password given is not the one of its private key."
                            : "its private key could not be read.";

                return false;

            }

        }

        /// <summary>
        /// A private key as PKCS#8 PEM: encrypted with the password, where
        /// there is one - see <see cref="KeyEncryption"/>.
        /// </summary>
        private static String KeyPEM(SigningKey  Key,
                                     String?     Password)

            => Key.ExportPem(Password, KeyEncryption);

        /// <summary>
        /// Whether a private key's PEM is encrypted.
        /// </summary>
        private static Boolean IsEncrypted(String PEM)

            => PEM.Contains(EncryptedKeyLabel, StringComparison.Ordinal);

        /// <summary>
        /// Sixteen random bytes, positive: what RFC 5280 asks of a serial
        /// number - unique, at most twenty bytes - and 64 bits of entropy more
        /// than the CA/Browser Forum asks for.
        /// </summary>
        private static Byte[] NewSerialNumber()
        {

            var serial = RandomNumberGenerator.GetBytes(16);

            serial[0] &= 0x7F;

            if (serial[0] == 0)
                serial[0] = 0x01;

            return serial;

        }

        #endregion

        #region (private) Checks

        private static Boolean ValidityIsFine(Int32 ValidDays, [NotNullWhen(false)] out String? Error)
        {

            Error = ValidDays < 1 || ValidDays > MaxValidityDays
                        ? $"A certificate holds for 1 to {MaxValidityDays} days; {ValidDays} is not among them."
                        : null;

            return Error is null;

        }

        /// <summary>
        /// A password for a private key: none at all, or one of
        /// <see cref="MinKeyPasswordLength"/> characters at least.
        /// </summary>
        private static Boolean KeyPasswordIsFine(String? Password, [NotNullWhen(false)] out String? Error)
        {

            Error = Password is not null && Password.Length < MinKeyPasswordLength
                        ? $"A password for a private key has {MinKeyPasswordLength} characters at least, or there is none."
                        : null;

            return Error is null;

        }

        /// <summary>
        /// Resolve the ISO 15118 edition for an issuance call: explicit value
        /// first, then the issuer's edition, then inferred from secp521r1/Ed448.
        /// </summary>
        private static ISO15118Version? ResolveISO15118Version(V2GDomain?          V2G,
                                                               ISO15118Version?    Explicit,
                                                               IssuedCertificate?  issuer,
                                                               KeyAlgorithm        KeyAlgorithm)
        {

            if (V2G is null)
                return null;

            if (Explicit is ISO15118Version given)
                return given;

            if (issuer?.V2GVersion is ISO15118Version issuerVersion)
                return issuerVersion;

            return KeyAlgorithm == KeyAlgorithm.ECC_P521 || KeyAlgorithm == KeyAlgorithm.Ed448
                       ? ISO15118Version.V20
                       : ISO15118Version.V2;

        }

        /// <summary>
        /// Whether the given ISO 15118 edition has a certificate of the given
        /// profile in the given domain, and for the given key.
        /// </summary>
        private static Boolean ISO15118IsFine(CertificateProfile                Profile,
                                              V2GDomain?                        V2G,
                                              ISO15118Version?                  V2GVersion,
                                              KeyAlgorithm                      KeyAlgorithm,
                                              [NotNullWhen(false)] out String?  Error)
        {

            Error = null;

            if (V2G is not V2GDomain domain)
                return true;

            if (!ISO15118.IsAllowed(Profile, domain, out Error))
                return false;

            var version = V2GVersion ?? ISO15118Version.V2;

            if (!ISO15118.IsKeyAllowed(version, KeyAlgorithm))
            {
                Error = version == ISO15118Version.V20
                            ? $"A certificate of ISO 15118-20 is for a key of ecc-p521 (secp521r1) or ed448; this one is for {KeyAlgorithm.Name}."
                            : $"A certificate of ISO 15118-2 is for a key of {ISO15118.KeyAlgorithm.Name} - secp256r1 - and none else; this one is for {KeyAlgorithm.Name}.";
                return false;
            }

            return true;

        }

        /// <summary>
        /// Whether a certificate of ISO 15118 is asked to carry alternative
        /// names, which its profiles have none of.
        /// </summary>
        private static Boolean NoNamesInISO15118(V2GDomain?                        V2G,
                                                 IReadOnlyList<String>             AlternativeNames,
                                                 [NotNullWhen(false)] out String?  Error)
        {

            Error = V2G is not null && AlternativeNames.Count > 0
                        ? "A certificate of ISO 15118 carries no alternative names: its common name is who it is."
                        : null;

            return Error is null;

        }

        /// <summary>
        /// The subject a certificate is made with: as given, and for a
        /// certificate of ISO 15118 with the DomainComponent of its domain
        /// first.
        /// </summary>
        private static Boolean TrySubjectOf(X500DistinguishedName                            Name,
                                            V2GDomain?                                       V2G,
                                            [NotNullWhen(true)]  out X500DistinguishedName?  Subject,
                                            [NotNullWhen(false)] out String?                 Error)
        {

            if (V2G is V2GDomain domain)
                return ISO15118.TryWithDomainComponent(Name, domain, out Subject, out Error);

            Subject  = Name;
            Error    = null;
            return true;

        }

        /// <summary>
        /// Whether a certificate of ISO 15118 fits where its edition carries
        /// it: 800 bytes at most for ISO 15118-2, 1,600 bytes for ISO 15118-20.
        /// </summary>
        private static Boolean FitsISO15118(X509Certificate2                  Certificate,
                                            V2GDomain?                        V2G,
                                            ISO15118Version?                  V2GVersion,
                                            [NotNullWhen(false)] out String?  Error)
        {

            if (V2G is null)
            {
                Error = null;
                return true;
            }

            var version = V2GVersion ?? ISO15118Version.V2;
            var limit   = ISO15118.MaxSizeOf(version);

            Error = Certificate.RawData.Length > limit
                        ? $"The certificate would be {Certificate.RawData.Length} bytes, and {version.DisplayName()} carries {limit} at most: " +
                           "a shorter subject - or a shorter address of the PKI, which the CRL and the OCSP responder are named by - makes it smaller."
                        : null;

            return Error is null;

        }

        /// <summary>
        /// Whether a certificate carries the signed certificate timestamp of
        /// the log in itself - those of servers and clients, whose TLS peers
        /// check one; not a CA's, and not one of ISO 15118, whose profiles
        /// have no room for it.
        /// </summary>
        private static Boolean EmbedsSCTs(CertificateProfile  Profile,
                                          V2GDomain?          V2G)

            => !Profile.IsCA() && V2G is null;

        private static Boolean PathLengthIsFine(Int32? PathLength, [NotNullWhen(false)] out String? Error)
        {

            Error = PathLength is < 0 or > 16
                        ? $"A path length is 0 to 16, or none at all; {PathLength} is not."
                        : null;

            return Error is null;

        }

        /// <summary>
        /// A server certificate's names, and its common name among them where
        /// it was given none and the common name reads as a host name: a
        /// browser and every TLS stack after RFC 6125 believe the alternative
        /// names alone, and a server certificate with none is one nobody can
        /// connect to.
        /// </summary>
        private static IReadOnlyList<String> WithHostName(CertificateProfile     Profile,
                                                          String                 CommonName,
                                                          IReadOnlyList<String>  AlternativeNames)

            => Profile == CertificateProfile.Server && AlternativeNames.Count == 0 && Issuance.AlternativeNames.LooksLikeAHostName(CommonName)
                   ? [ CommonName ]
                   : AlternativeNames;

        #endregion

    }

}
