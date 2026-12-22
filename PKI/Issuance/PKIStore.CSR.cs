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

using Newtonsoft.Json.Linq;

#endregion

namespace cloud.charging.open.PKI.Issuance
{

    /// <summary>
    /// What a CSR says, before anything is signed: who it is about, its key,
    /// the names it asks for and whether its signature holds.
    /// </summary>
    public sealed record CSRInspection(String                 Subject,
                                       String?                CommonName,
                                       String                 KeyAlgorithm,
                                       Boolean                KeySupported,
                                       IReadOnlyList<String>  SubjectAlternativeNames,
                                       Boolean                SignatureValid)
    {

        public JObject ToJSON()

            => new (
                   new JProperty("subject",                  Subject),
                   new JProperty("commonName",               CommonName),
                   new JProperty("keyAlgorithm",             KeyAlgorithm),
                   new JProperty("keySupported",             KeySupported),
                   new JProperty("subjectAlternativeNames",  new JArray(SubjectAlternativeNames)),
                   new JProperty("signatureValid",           SignatureValid)
               );

    }


    public sealed partial class PKIStore
    {

        #region (static) TryInspectCSR(CSR, out Inspection, out Error)

        /// <summary>
        /// What a CSR says, without signing anything - and whether its
        /// signature holds, which a request that does not hold is still
        /// shown for: somebody pasting it wants to know what is in it.
        /// </summary>
        public static Boolean TryInspectCSR(String                                    CSR,
                                            [NotNullWhen(true)]  out CSRInspection?   Inspection,
                                            [NotNullWhen(false)] out String?          Error)
        {

            Inspection = null;

            var signatureValid = true;

            if (!TryLoadCSR(CSR, out var request, out Error))
            {
                signatureValid = false;
                if (!TryLoadCSR(CSR, out request, out _, SkipSignature: true))
                    return false;
                Error = null;
            }

            Inspection = new CSRInspection(
                             Subject:                  request!.SubjectName.Name,
                             CommonName:               CommonNameOf(request.SubjectName),
                             KeyAlgorithm:             KeyAlgorithm.Of(request.PublicKey)?.Name ?? KeyAlgorithm.Describe(request.PublicKey),
                             KeySupported:             KeyAlgorithm.Of(request.PublicKey) is not null,
                             SubjectAlternativeNames:  AlternativeNames_Of(request),
                             SignatureValid:           signatureValid
                         );

            return true;

        }

        #endregion


        #region (private static) Reading a CSR

        private sealed record LoadedCSR(X500DistinguishedName    SubjectName,
                                        PublicKey                PublicKey,
                                        X509ExtensionCollection  CertificateExtensions);

        /// <summary>
        /// A CSR from its PEM - under either label it is written with - or
        /// from Base64 of its DER; its signature checked unless told not to.
        /// Falls back to BouncyCastle for Ed448 requests, which .NET's
        /// <see cref="CertificateRequest"/> does not decode yet.
        /// </summary>
        private static Boolean TryLoadCSR(String                                  CSR,
                                          [NotNullWhen(true)]  out LoadedCSR?     Request,
                                          [NotNullWhen(false)] out String?        Error,
                                          Boolean                                 SkipSignature = false)
        {

            Request  = null;
            Error    = null;

            var text = CSR?.Trim() ?? "";

            if (text.Length == 0)
            {
                Error = "There is no CSR to sign.";
                return false;
            }

            // "NEW CERTIFICATE REQUEST" is what some tools - and older
            // charging stations - write; it is the same structure.
            text = text.Replace("-----BEGIN NEW CERTIFICATE REQUEST-----", "-----BEGIN CERTIFICATE REQUEST-----").
                        Replace("-----END NEW CERTIFICATE REQUEST-----",   "-----END CERTIFICATE REQUEST-----");

            if (!text.Contains("-----BEGIN"))
                text = "-----BEGIN CERTIFICATE REQUEST-----\n" + text + "\n-----END CERTIFICATE REQUEST-----";

            var options = CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions |
                          (SkipSignature ? CertificateRequestLoadOptions.SkipSignatureValidation : CertificateRequestLoadOptions.Default);

            try
            {
                var netRequest = CertificateRequest.LoadSigningRequestPem(text, HashAlgorithmName.SHA256, options, RSASignaturePadding.Pkcs1);
                var extensions = new X509ExtensionCollection();
                foreach (var ext in netRequest.CertificateExtensions)
                    extensions.Add(ext);

                Request = new LoadedCSR(netRequest.SubjectName, netRequest.PublicKey, extensions);
                return true;
            }
            // A signature of an algorithm .NET does not know - Ed448, but MD5 as
            // well - is a NotSupportedException, and a point off its curve is a
            // PlatformNotSupportedException on Windows.
            catch (Exception e) when (e is CryptographicException or ArgumentException or NotSupportedException)
            {

                String? bcError = null;

                // Ed448 alone gets its second reading: what .NET refuses of any
                // other key - a signature with MD5, say - stays refused.
                if (BouncyCrypto.IsEd448CSR(text) &&
                    BouncyCrypto.TryLoadCSR(text, SkipSignature, out var subject, out var publicKey, out var extensions, out bcError))
                {
                    Request = new LoadedCSR(subject, publicKey, extensions);
                    return true;
                }

                Error = SkipSignature
                            ? $"This is no certificate signing request: {bcError ?? e.Message}"
                            : $"The CSR could not be read, or its signature does not hold: {bcError ?? e.Message}";
                return false;

            }

        }

        /// <summary>
        /// The alternative names a CSR asks for.
        /// </summary>
        private static List<String> AlternativeNames_Of(LoadedCSR Request)

            => AlternativeNames.Of(Request.CertificateExtensions);

        /// <summary>
        /// The common name of a CSR, and the names its certificate is valid
        /// for: those it asks for, where they are taken, and those given -
        /// each checked, and a server's common name among them where it has
        /// none else.
        /// </summary>
        private static Boolean TryNamesOf(LoadedCSR                                         Request,
                                          CertificateProfile                                Profile,
                                          IReadOnlyList<String>                             Given,
                                          Boolean                                           TakeThem,
                                          Boolean                                           AddHostName,
                                          [NotNullWhen(true)]  out String?                  CommonName,
                                          [NotNullWhen(true)]  out IReadOnlyList<String>?   Names,
                                          [NotNullWhen(false)] out String?                  Error)
        {

            Names       = null;
            Error       = null;
            CommonName  = CommonNameOf(Request.SubjectName);

            if (CommonName is null)
            {
                Error = "The CSR names no common name, and a certificate of this PKI is found by its common name.";
                return false;
            }

            var names = new List<String>();

            if (TakeThem)
                names.AddRange(AlternativeNames_Of(Request));

            foreach (var name in Given)
                if (!names.Contains(name, StringComparer.OrdinalIgnoreCase))
                    names.Add(name);

            foreach (var name in names)
            {
                if (!Issuance.AlternativeNames.IsValid(name, out var why))
                {
                    Error = why;
                    return false;
                }
            }

            Names = AddHostName
                        ? WithHostName(Profile, CommonName, names)
                        : names;

            return true;

        }

        /// <summary>
        /// The common name of a distinguished name, or null where it has none.
        /// </summary>
        private static String? CommonNameOf(X500DistinguishedName Name)
        {

            foreach (var part in Name.EnumerateRelativeDistinguishedNames())
            {
                if (!part.HasMultipleElements && part.GetSingleElementType().Value == "2.5.4.3")
                    return part.GetSingleElementValue()?.Trim() is { Length: > 0 } commonName ? commonName : null;
            }

            return null;

        }

        #endregion

    }

}
