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
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.ACME.Server;

using cloud.charging.open.PKI.Issuance;
using cloud.charging.open.PKI.Revocation;

#endregion

namespace cloud.charging.open.PKI.Enrollment
{

    /// <summary>
    /// What signs for Hermod's ACME server (<see cref="ACMEServer"/>) in the
    /// PKI: the CAs of its <see cref="PKIStore"/>. A profile names its CA by
    /// the SHA-256 fingerprint of it ("issuer"), and is a server's or a
    /// client's certificate ("profile") - ACME makes no CA.
    /// </summary>
    public sealed class PKIACMEIssuer : IACMEIssuer
    {

        #region Data

        private readonly PKI? pki;

        /// <summary>
        /// The PKI's words for a profile, without a PKI: what the settings are
        /// checked with before there is one, or apart from one.
        /// </summary>
        public static readonly PKIACMEIssuer Words = new (null);

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The CAs of the given PKI, signing for ACME.
        /// </summary>
        public PKIACMEIssuer(PKI? PKI)
        {
            this.pki = PKI;
        }

        #endregion


        #region TryCheck(Profile, Where, out Checked, out Error)

        public Boolean TryCheck(ACMEServerProfile                            Profile,
                                String                                       Where,
                                [NotNullWhen(true)]  out ACMEServerProfile?  Checked,
                                [NotNullWhen(false)] out String?             Error)
        {

            Checked = null;
            Error   = null;

            var issuer = PKIStore.Normalized(Profile.Issuer);

            if (issuer.Length != 64)
            {
                Error = $"The \"issuer\" of {Where} is the SHA-256 fingerprint of a CA of this PKI.";
                return false;
            }

            if (!CertificateProfileExtensions.TryParse(Profile.Profile, out var profile) ||
                profile is not (CertificateProfile.Server or CertificateProfile.Client))
            {
                Error = $"The \"profile\" of {Where} is \"server\" or \"client\": ACME makes no CA.";
                return false;
            }

            if (Profile.ValidDays > PKIStore.MaxValidityDays)
            {
                Error = $"The \"validDays\" of {Where} is 1 to {PKIStore.MaxValidityDays}.";
                return false;
            }

            Checked = Profile with { Issuer = issuer, Profile = profile.Value.AsText() };
            return true;

        }

        #endregion

        #region WhyNot(Profile) / InWords(Profile) / NameOf(Profile)

        public String? WhyNot(ACMEServerProfile Profile)
            => PKI.WhyNoUnattendedSigning(Profile.Issuer, "ACME");

        public String InWords(ACMEServerProfile Profile)
            => ProfileOf(Profile).InWords();

        public String NameOf(ACMEServerProfile Profile)
            => PKI.Store.Get(Profile.Issuer)?.CommonName ?? Profile.Issuer;

        #endregion

        #region TryIssue(Profile, CSR, CommonName, Names, SignedFor, out Certificate, out Error, out NotSaved)

        public Boolean TryIssue(ACMEServerProfile                                Profile,
                                Byte[]                                           CSR,
                                String                                           CommonName,
                                IReadOnlyList<String>                            Names,
                                String                                           SignedFor,
                                [NotNullWhen(true)]  out ACMEIssuedCertificate?  Certificate,
                                [NotNullWhen(false)] out String?                 Error,
                                out Boolean                                      NotSaved)
        {

            Certificate = null;

            if (!PKI.Store.TryIssueForNames(Profile.Issuer, ProfileOf(Profile), Convert.ToBase64String(CSR), CommonName, Names,
                                            Profile.ValidDays, SignedFor,
                                            out var issued, out Error, out NotSaved))
            {
                return false;
            }

            Certificate = Of(issued);
            return true;

        }

        #endregion

        #region Get(Id) / BySerialNumber(SerialNumber, AuthorityKeyIdentifier)

        public ACMEIssuedCertificate? Get(String Id)
            => PKI.Store.Get(Id) is IssuedCertificate certificate ? Of(certificate) : null;

        public ACMEIssuedCertificate? BySerialNumber(Byte[] SerialNumber,
                                                     Byte[] AuthorityKeyIdentifier)
        {

            var serialHex = Convert.ToHexString(SerialNumber);

            foreach (var candidate in PKI.Store.Find().Where(one => !one.Profile.IsCA() &&
                                                                    (one.SerialNumber.Equals(serialHex, StringComparison.OrdinalIgnoreCase) ||
                                                                     one.SerialNumber.TrimStart('0').Equals(serialHex.TrimStart('0'), StringComparison.OrdinalIgnoreCase))))
            {

                using var x509 = PKI.Store.Load(candidate.Id);

                var aki = x509?.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().FirstOrDefault()?.KeyIdentifier;

                if (aki is not null && aki.Value.Span.SequenceEqual(AuthorityKeyIdentifier))
                    return Of(candidate);

            }

            return null;

        }

        #endregion

        #region ChainPEM(Id) / AlternateChainsPEM(Id)

        public String? ChainPEM(String Id)
            => PKI.Store.ChainPEM(Id);

        public IReadOnlyList<String> AlternateChainsPEM(String Id)
            => PKI.Store.AlternateChainsPEM(Id);

        #endregion

        #region TryRevoke(Id, Reason, RevokedBy, out Revoked, out Error, out Warning, out NotSaved)

        public Boolean TryRevoke(String                                           Id,
                                 Int32                                            Reason,
                                 String                                           RevokedBy,
                                 [NotNullWhen(true)]  out ACMEIssuedCertificate?  Revoked,
                                 [NotNullWhen(false)] out String?                 Error,
                                 out String?                                      Warning,
                                 out Boolean                                      NotSaved)
        {

            Revoked = null;

            if (!PKI.Store.TryRevoke(Id, (X509RevocationReason) Reason, null, RevokedBy,
                                     out var revoked, out Error, out Warning, out _, out NotSaved))
            {
                return false;
            }

            Revoked = Of(revoked);
            return true;

        }

        #endregion


        #region (private) PKI / ProfileOf(Profile) / Of(Certificate)

        private PKI PKI
            => pki ?? throw new InvalidOperationException("These are the PKI's words for a profile alone: there is no PKI to sign.");

        private static CertificateProfile ProfileOf(ACMEServerProfile Profile)

            => CertificateProfileExtensions.TryParse(Profile.Profile, out var profile) && profile is CertificateProfile known
                   ? known
                   : CertificateProfile.Server;

        private static ACMEIssuedCertificate Of(IssuedCertificate Certificate)

            => new (Certificate.Id,
                    Certificate.CommonName,
                    Certificate.SubjectAlternativeNames,
                    Certificate.NotBefore,
                    Certificate.NotAfter,
                    Certificate.Profile.IsCA(),
                    Certificate.RevokedAt,
                    Certificate.InWords);

        #endregion

    }

}
