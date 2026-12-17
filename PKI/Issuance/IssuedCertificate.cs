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

using System.Globalization;

using Newtonsoft.Json.Linq;

#endregion

namespace cloud.charging.open.PKI.Issuance
{

    /// <summary>
    /// One certificate this PKI made: what it is, who it is about, who signed
    /// it, for how long it holds - and who asked for it, and when.
    /// </summary>
    /// <remarks>
    /// What the index of the store keeps of a certificate, so that a list of
    /// a thousand of them is drawn without reading a thousand files. The
    /// certificate itself is the file beside it, and is what anything that
    /// signs or is shown reads.
    ///
    /// Whether its key is encrypted is what the key file says, as whether
    /// there is one is: the store reads both from the disk when it starts.
    /// Whether it was revoked is what the store's list of revocations says,
    /// which outlives the certificate - see <see cref="Revocation.RevokedCertificate"/>.
    /// </remarks>
    public sealed record IssuedCertificate(String                  Id,
                                           CertificateProfile      Profile,
                                           String                  CommonName,
                                           String                  Subject,
                                           String                  Issuer,
                                           String?                 IssuerId,
                                           String                  SerialNumber,
                                           DateTimeOffset          NotBefore,
                                           DateTimeOffset          NotAfter,
                                           String                  KeyAlgorithm,
                                           IReadOnlyList<String>   SubjectAlternativeNames,
                                           Int32?                  PathLength,
                                           Boolean                 HasPrivateKey,
                                           Boolean                 KeyEncrypted,
                                           Boolean                 FromCSR,
                                           DateTimeOffset          CreatedAt,
                                           String?                 CreatedBy,
                                           DateTimeOffset?         RevokedAt         = null,
                                           String?                 RevocationReason  = null,
                                           V2GDomain?              V2G               = null,
                                           ISO15118Version?        V2GVersion        = null)
    {

        #region InWords

        /// <summary>
        /// What it is, as a sentence says it: "root CA", "server certificate" -
        /// or for a certificate of ISO 15118, "V2G root CA", "SECC certificate".
        /// </summary>
        public String InWords
            => V2G is V2GDomain domain
                   ? ISO15118.InWords(Profile, domain)
                   : Profile.InWords();

        #endregion

        #region StatusAt(Now)

        /// <summary>
        /// "revoked", "valid", "expired" or "notYetValid", at the given time.
        /// </summary>
        public String StatusAt(DateTimeOffset Now)

            => RevokedAt is not null
                   ? "revoked"
                   : Now < NotBefore
                   ? "notYetValid"
                   : Now > NotAfter
                         ? "expired"
                         : "valid";

        #endregion

        #region ToJSON(Now)

        /// <summary>
        /// The certificate as the list of the web interface shows it, and as
        /// the index keeps it - with its status at the given time, which the
        /// index does not keep.
        /// </summary>
        public JObject ToJSON(DateTimeOffset? Now = null)
        {

            var json = new JObject(
                           new JProperty("id",                       Id),
                           new JProperty("profile",                  Profile.AsText()),
                           new JProperty("commonName",               CommonName),
                           new JProperty("subject",                  Subject),
                           new JProperty("issuer",                   Issuer),
                           new JProperty("issuerId",                 IssuerId),
                           new JProperty("serialNumber",             SerialNumber),
                           new JProperty("notBefore",                NotBefore.ToString("o", CultureInfo.InvariantCulture)),
                           new JProperty("notAfter",                 NotAfter. ToString("o", CultureInfo.InvariantCulture)),
                           new JProperty("keyAlgorithm",             KeyAlgorithm),
                           new JProperty("subjectAlternativeNames",  new JArray(SubjectAlternativeNames)),
                           new JProperty("pathLength",               PathLength),
                           new JProperty("hasPrivateKey",            HasPrivateKey),
                           new JProperty("keyEncrypted",             KeyEncrypted),
                           new JProperty("fromCSR",                  FromCSR),
                           new JProperty("createdAt",                CreatedAt.ToString("o", CultureInfo.InvariantCulture)),
                           new JProperty("createdBy",                CreatedBy),
                           new JProperty("revokedAt",                RevokedAt?.ToString("o", CultureInfo.InvariantCulture)),
                           new JProperty("revocationReason",         RevocationReason),
                           new JProperty("v2g",                      V2G?.AsText()),
                           new JProperty("v2gVersion",               V2GVersion?.AsText())
                       );

            if (Now is not null)
                json.Add(new JProperty("status", StatusAt(Now.Value)));

            return json;

        }

        #endregion

        #region TryParse(JSON, out Certificate)

        /// <summary>
        /// One entry of the index, or null where it is not one: an entry
        /// somebody broke by hand is passed over rather than stopping the
        /// start, and the certificate it was about is still a file somebody
        /// can look at. Whether it was revoked is not read from here: the list
        /// of revocations says that.
        /// </summary>
        public static IssuedCertificate? TryParse(JToken JSON)
        {

            try
            {

                if (JSON is not JObject json ||
                    !CertificateProfileExtensions.TryParse(json.Value<String>("profile"), out var profile))
                {
                    return null;
                }

                var v2g = ISO15118.TryParse(json.Value<String>("v2g"), out var parsedV2G) ? parsedV2G : null;
                var v2gVersion = v2g is null
                                     ? null
                                     : ISO15118.TryParseVersion(json.Value<String>("v2gVersion"), out var parsedVersion)
                                           ? parsedVersion
                                           : ISO15118Version.V2;

                return new IssuedCertificate(
                           Id:                       json.Value<String>("id")!.ToLowerInvariant(),
                           Profile:                  profile.Value,
                           CommonName:               json.Value<String>("commonName")    ?? "",
                           Subject:                  json.Value<String>("subject")       ?? "",
                           Issuer:                   json.Value<String>("issuer")        ?? "",
                           IssuerId:                 json.Value<String>("issuerId")?.ToLowerInvariant(),
                           SerialNumber:             json.Value<String>("serialNumber")  ?? "",
                           NotBefore:                DateTimeOffset.Parse(json.Value<String>("notBefore")!, CultureInfo.InvariantCulture),
                           NotAfter:                 DateTimeOffset.Parse(json.Value<String>("notAfter")!,  CultureInfo.InvariantCulture),
                           KeyAlgorithm:             json.Value<String>("keyAlgorithm")  ?? "",
                           SubjectAlternativeNames:  json["subjectAlternativeNames"]?.Values<String>().OfType<String>().ToList() ?? [],
                           PathLength:               json.Value<Int32?>("pathLength"),
                           HasPrivateKey:            json.Value<Boolean?>("hasPrivateKey") ?? false,
                           KeyEncrypted:             json.Value<Boolean?>("keyEncrypted")  ?? false,
                           FromCSR:                  json.Value<Boolean?>("fromCSR")       ?? false,
                           CreatedAt:                DateTimeOffset.Parse(json.Value<String>("createdAt")!, CultureInfo.InvariantCulture),
                           CreatedBy:                json.Value<String>("createdBy"),
                           V2G:                      v2g,
                           V2GVersion:               v2gVersion
                       );

            }
            catch (Exception)
            {
                return null;
            }

        }

        #endregion

    }

}
