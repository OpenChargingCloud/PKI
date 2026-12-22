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
using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

using NetX509Extension = System.Security.Cryptography.X509Certificates.X509Extension;

using cloud.charging.open.PKI.Revocation;

#endregion

namespace cloud.charging.open.PKI.Issuance
{

    /// <summary>
    /// A private key this PKI signs with: either a .NET asymmetric algorithm
    /// (ECDSA or RSA) or a BouncyCastle Ed448 private key, which .NET does not
    /// yet represent with an <see cref="AsymmetricAlgorithm"/> subclass.
    /// </summary>
    internal sealed class SigningKey : IDisposable
    {

        public AsymmetricAlgorithm?       NetKey    { get; }
        public Ed448PrivateKeyParameters? Ed448Key  { get; }

        public Boolean IsEd448
            => Ed448Key is not null;

        public SigningKey(AsymmetricAlgorithm NetKey)
        {
            this.NetKey = NetKey;
        }

        public SigningKey(Ed448PrivateKeyParameters Ed448Key)
        {
            this.Ed448Key = Ed448Key;
        }

        /// <summary>
        /// The matching .NET <see cref="PublicKey"/> (including SubjectPublicKeyInfo
        /// for Ed448, OID 1.3.101.113).
        /// </summary>
        public PublicKey CreatePublicKey()
        {

            if (NetKey is not null)
                return new PublicKey(NetKey);

            var spki = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(Ed448Key!.GeneratePublicKey()).GetDerEncoded();
            return PublicKey.CreateFromSubjectPublicKeyInfo(spki, out _);

        }

        /// <summary>
        /// The unencrypted PKCS#8 PrivateKeyInfo DER bytes of this key.
        /// </summary>
        public Byte[] ExportPkcs8PrivateKey()

            => NetKey is not null
                   ? NetKey.ExportPkcs8PrivateKey()
                   : PrivateKeyInfoFactory.CreatePrivateKeyInfo(Ed448Key!).GetDerEncoded();

        /// <summary>
        /// The private key as PKCS#8 PEM: encrypted with PBES2 (AES-256-CBC,
        /// PBKDF2-HMAC-SHA256) where <paramref name="Password"/> is given.
        /// </summary>
        public String ExportPem(String?        Password,
                                PbeParameters  Encryption)
        {

            if (NetKey is not null)
                return (Password is null
                            ? NetKey.ExportPkcs8PrivateKeyPem()
                            : NetKey.ExportEncryptedPkcs8PrivateKeyPem(Password, Encryption)) + "\n";

            var pkcs8 = ExportPkcs8PrivateKey();

            return (Password is null
                        ? PemEncoding.WriteString("PRIVATE KEY", pkcs8)
                        : BouncyCrypto.EncryptPkcs8Pem(pkcs8, Password, Encryption)) + "\n";

        }

        public void Dispose()
        {
            NetKey?.Dispose();
        }

    }


    /// <summary>
    /// BouncyCastle bridge for Ed448 (RFC 8410, ISO 15118-20) keys, X.509
    /// certificates, CSRs, CRLs, OCSP signatures and PKCS#12 bundles — where
    /// .NET's <see cref="System.Security.Cryptography"/> does not provide a
    /// native Ed448 implementation yet.
    /// </summary>
    public static class BouncyCrypto
    {

        /// <summary>
        /// DER-encoded AlgorithmIdentifier for pure Ed448 (RFC 8410, section 3):
        /// SEQUENCE { OBJECT IDENTIFIER 1.3.101.113 } with no parameters.
        /// </summary>
        internal static readonly Byte[] Ed448AlgorithmIdentifier = EncodeEd448AlgorithmIdentifier();

        private const String PBES2OID          = "1.2.840.113549.1.5.13";
        private const String PBKDF2OID         = "1.2.840.113549.1.5.12";
        private const String HmacWithSHA256OID = "1.2.840.113549.2.9";
        private const String Aes256CbcOID      = "2.16.840.1.101.3.4.1.42";

        private static Byte[] EncodeEd448AlgorithmIdentifier()
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
                writer.WriteObjectIdentifier(KeyAlgorithm.Ed448OID);
            return writer.Encode();
        }

        #region Key generation and PKCS#8 PEM

        /// <summary>
        /// Generate a new Ed448 private key.
        /// </summary>
        internal static SigningKey GenerateEd448Key()
            => new (new Ed448PrivateKeyParameters(new SecureRandom()));

        /// <summary>
        /// Encrypt raw PKCS#8 DER bytes with PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC)
        /// matching <see cref="PKIStore.KeyEncryption"/> and return an
        /// ENCRYPTED PRIVATE KEY PEM string.
        /// </summary>
        internal static String EncryptPkcs8Pem(Byte[]         Pkcs8Der,
                                               String         Password,
                                               PbeParameters  Encryption)
        {

            var salt       = RandomNumberGenerator.GetBytes(16);
            var iv         = RandomNumberGenerator.GetBytes(16);
            var derivedKey = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(Password),
                                                       salt,
                                                       Encryption.IterationCount,
                                                       HashAlgorithmName.SHA256,
                                                       32);

            Byte[] ciphertext;
            using (var aes = Aes.Create())
            {
                aes.Key    = derivedKey;
                ciphertext = aes.EncryptCbc(Pkcs8Der, iv, PaddingMode.PKCS7);
            }

            CryptographicOperations.ZeroMemory(derivedKey);

            // RFC 5958 EncryptedPrivateKeyInfo ::= SEQUENCE {
            //   encryptionAlgorithm AlgorithmIdentifier, -- PBES2
            //   encryptedData       OCTET STRING
            // }
            var writer = new AsnWriter(AsnEncodingRules.DER);

            using (writer.PushSequence())
            {

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(PBES2OID);

                    // PBES2-params
                    using (writer.PushSequence())
                    {

                        // keyDerivationFunc: PBKDF2
                        using (writer.PushSequence())
                        {
                            writer.WriteObjectIdentifier(PBKDF2OID);
                            using (writer.PushSequence())
                            {
                                writer.WriteOctetString(salt);
                                writer.WriteInteger(Encryption.IterationCount);
                                using (writer.PushSequence())
                                {
                                    writer.WriteObjectIdentifier(HmacWithSHA256OID);
                                    writer.WriteNull();
                                }
                            }
                        }

                        // encryptionScheme: aes256-CBC
                        using (writer.PushSequence())
                        {
                            writer.WriteObjectIdentifier(Aes256CbcOID);
                            writer.WriteOctetString(iv);
                        }

                    }
                }

                writer.WriteOctetString(ciphertext);

            }

            return PemEncoding.WriteString("ENCRYPTED PRIVATE KEY", writer.Encode());

        }

        /// <summary>
        /// Import an unencrypted or encrypted PKCS#8 PEM containing an Ed448 private key.
        /// </summary>
        internal static Boolean TryImportEd448PrivateKeyPem(String                              PEM,
                                                            String?                             Password,
                                                            [NotNullWhen(true)]  out SigningKey? Key,
                                                            [NotNullWhen(false)] out String?     Error)
        {

            Key    = null;
            Error  = null;

            if (!PemEncoding.TryFind(PEM, out var fields))
            {
                Error = "its private key could not be read.";
                return false;
            }

            var label     = PEM.AsSpan(fields.Label);
            var encrypted = label.Equals("ENCRYPTED PRIVATE KEY", StringComparison.Ordinal);

            if (encrypted && String.IsNullOrEmpty(Password))
            {
                Error = "its private key has a password, and none was given.";
                return false;
            }

            try
            {

                var der = Convert.FromBase64String(PEM[fields.Base64Data]);

                AsymmetricKeyParameter parameter = encrypted
                                                       ? PrivateKeyFactory.DecryptKey(Password!.ToCharArray(), EncryptedPrivateKeyInfo.GetInstance(der))
                                                       : PrivateKeyFactory.CreateKey(der);

                if (parameter is not Ed448PrivateKeyParameters ed448)
                {
                    Error = "its private key is not an Ed448 key.";
                    return false;
                }

                Key = new SigningKey(ed448);
                return true;

            }
            catch (Exception)
            {
                Error = encrypted
                            ? "the password given is not the one of its private key."
                            : "its private key could not be read.";
                return false;
            }

        }

        #endregion

        #region X.509 certificate creation and verification

        /// <summary>
        /// Build and sign an X.509 v3 certificate via BouncyCastle — used whenever
        /// either the subject public key or the issuer signing key is Ed448.
        /// </summary>
        internal static X509Certificate2 CreateCertificate(X500DistinguishedName          Subject,
                                                           X500DistinguishedName          IssuerName,
                                                           PublicKey                      SubjectPublicKey,
                                                           SigningKey                     IssuerKey,
                                                           IEnumerable<NetX509Extension>  Extensions,
                                                           DateTimeOffset                 NotBefore,
                                                           DateTimeOffset                 NotAfter,
                                                           Byte[]                         SerialNumber)
        {

            var generator = new X509V3CertificateGenerator();

            generator.SetSerialNumber(new BigInteger(1, SerialNumber));
            generator.SetIssuerDN    (X509Name.GetInstance(IssuerName.RawData));
            generator.SetSubjectDN   (X509Name.GetInstance(Subject.RawData));
            generator.SetNotBefore   (NotBefore.UtcDateTime);
            generator.SetNotAfter    (NotAfter. UtcDateTime);
            generator.SetPublicKey   (PublicKeyFactory.CreateKey(SubjectPublicKey.ExportSubjectPublicKeyInfo()));

            foreach (var extension in Extensions)
                generator.AddExtension(new DerObjectIdentifier(extension.Oid!.Value!),
                                       extension.Critical,
                                       Asn1Object.FromByteArray(extension.RawData));

            var (privateKey, signatureAlgorithm) = ToBouncySigningKey(IssuerKey);
            var signed                           = generator.Generate(new Asn1SignatureFactory(signatureAlgorithm, privateKey));

            return X509CertificateLoader.LoadCertificate(signed.GetEncoded());

        }

        /// <summary>
        /// Verify that <paramref name="Certificate"/>'s signature holds under
        /// <paramref name="Issuer"/>'s public key — works for ECDSA, RSA and Ed448.
        /// </summary>
        public static Boolean VerifyCertificateSignature(X509Certificate2 Certificate,
                                                         X509Certificate2 Issuer)
        {

            try
            {
                var bcCert   = new X509CertificateParser().ReadCertificate(Certificate.RawData);
                var bcIssuer = PublicKeyFactory.CreateKey(Issuer.PublicKey.ExportSubjectPublicKeyInfo());
                bcCert.Verify(bcIssuer);
                return true;
            }
            catch (Exception)
            {
                return false;
            }

        }

        /// <summary>
        /// RFC 5280, section 4.2.1.2 (1) Subject Key Identifier (SHA-1 of the
        /// public key bit string), safe for any key algorithm including Ed448.
        /// </summary>
        internal static X509SubjectKeyIdentifierExtension SubjectKeyIdentifierOf(PublicKey PublicKey)
            => new (SHA1.HashData(PublicKey.EncodedKeyValue.RawData), critical: false);

        /// <summary>
        /// Authority Key Identifier referencing the issuer's Subject Key Identifier
        /// (or the SHA-1 of its public key bit string), safe for any key algorithm including Ed448.
        /// </summary>
        internal static X509AuthorityKeyIdentifierExtension AuthorityKeyIdentifierOf(X509Certificate2 Issuer)
        {

            var ski = Issuer.Extensions.OfType<X509SubjectKeyIdentifierExtension>().FirstOrDefault();

            return ski is not null
                       ? X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(ski.SubjectKeyIdentifierBytes.Span)
                       : X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(SHA1.HashData(Issuer.PublicKey.EncodedKeyValue.RawData));

        }

        private static (AsymmetricKeyParameter Key, String SignatureAlgorithm) ToBouncySigningKey(SigningKey Key)
        {

            if (Key.Ed448Key is not null)
                return (Key.Ed448Key, "Ed448");

            if (Key.NetKey is ECDsa ecdsa)
            {
                var bcKey = PrivateKeyFactory.CreateKey(ecdsa.ExportPkcs8PrivateKey());
                var alg   = ecdsa.KeySize switch {
                                256 => "SHA256WITHECDSA",
                                384 => "SHA384WITHECDSA",
                                _   => "SHA512WITHECDSA"
                            };
                return (bcKey, alg);
            }

            if (Key.NetKey is RSA rsa)
                return (PrivateKeyFactory.CreateKey(rsa.ExportPkcs8PrivateKey()), "SHA256WITHRSA");

            throw new NotSupportedException($"A key of {Key.NetKey?.GetType().Name ?? "unknown"} signs nothing here.");

        }

        #endregion

        #region CSR loading and creation (Ed448)

        /// <summary>
        /// Whether a PEM-encoded PKCS#10 CSR is one for an Ed448 key.
        /// </summary>
        internal static Boolean IsEd448CSR(String PEM)
        {

            if (!PemEncoding.TryFind(PEM, out var fields))
                return false;

            try
            {
                return new Pkcs10CertificationRequest(Convert.FromBase64String(PEM[fields.Base64Data])).
                           GetCertificationRequestInfo().SubjectPublicKeyInfo.Algorithm.Algorithm.Id == KeyAlgorithm.Ed448OID;
            }
            catch (Exception)
            {
                return false;
            }

        }

        /// <summary>
        /// Parse a PEM-encoded PKCS#10 CSR via BouncyCastle (used when .NET's
        /// <see cref="CertificateRequest.LoadSigningRequestPem"/> cannot decode
        /// an Ed448 request).
        /// </summary>
        internal static Boolean TryLoadCSR(String                                             PEM,
                                           Boolean                                            SkipSignature,
                                           [NotNullWhen(true)]  out X500DistinguishedName?    SubjectName,
                                           [NotNullWhen(true)]  out PublicKey?                PublicKey,
                                           [NotNullWhen(true)]  out X509ExtensionCollection?  Extensions,
                                           [NotNullWhen(false)] out String?                   Error)
        {

            SubjectName  = null;
            PublicKey    = null;
            Extensions   = null;
            Error        = null;

            if (!PemEncoding.TryFind(PEM, out var fields))
            {
                Error = "This is no certificate signing request.";
                return false;
            }

            try
            {

                var der = Convert.FromBase64String(PEM[fields.Base64Data]);
                var csr = new Pkcs10CertificationRequest(der);

                if (!SkipSignature && !csr.Verify())
                {
                    Error = "The CSR's signature does not hold.";
                    return false;
                }

                var info        = csr.GetCertificationRequestInfo();
                var subject     = new X500DistinguishedName(info.Subject.GetDerEncoded());
                var publicKey   = PublicKey.CreateFromSubjectPublicKeyInfo(info.SubjectPublicKeyInfo.GetDerEncoded(), out _);
                var extensions  = new X509ExtensionCollection();

                if (csr.GetRequestedExtensions() is X509Extensions requested)
                {
                    foreach (var oid in requested.ExtensionOids)
                    {
                        var ext = requested.GetExtension(oid);
                        extensions.Add(new NetX509Extension(new Oid(oid.Id), ext.Value.GetOctets(), ext.IsCritical));
                    }
                }

                SubjectName  = subject;
                PublicKey    = publicKey;
                Extensions   = extensions;
                return true;

            }
            catch (Exception e)
            {
                Error = SkipSignature
                            ? $"This is no certificate signing request: {e.Message}"
                            : $"The CSR could not be read, or its signature does not hold: {e.Message}";
                return false;
            }

        }

        /// <summary>
        /// Create a PKCS#10 CSR PEM signed with a newly generated Ed448 key —
        /// useful for clients and tests enrolling Ed448 keys.
        /// </summary>
        public static String CreateEd448CSRPem(X500DistinguishedName  Subject,
                                               out Byte[]             PrivateKeyPkcs8)
        {

            var privateKey = new Ed448PrivateKeyParameters(new SecureRandom());
            var publicKey  = privateKey.GeneratePublicKey();

            var csr        = new Pkcs10CertificationRequest(
                                 new Asn1SignatureFactory("Ed448", privateKey),
                                 X509Name.GetInstance(Subject.RawData),
                                 publicKey,
                                 // RFC 2986, section 4.1: the attributes are
                                 // there, even where there is none of them.
                                 new DerSet()
                             );

            PrivateKeyPkcs8 = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey).GetDerEncoded();

            return PemEncoding.WriteString("CERTIFICATE REQUEST", csr.GetDerEncoded()) + "\n";

        }

        #endregion

        #region CRL, OCSP and PKCS#12 (Ed448)

        /// <summary>
        /// Build and sign a DER-encoded X.509 v2 CRL using an Ed448 CA key.
        /// </summary>
        internal static Byte[] BuildEd448CRL(X509Certificate2                 CACertificate,
                                             Ed448PrivateKeyParameters        CAKey,
                                             IEnumerable<RevokedCertificate>  RevokedEntries,
                                             System.Numerics.BigInteger       CRLNumber,
                                             DateTimeOffset                   ThisUpdate,
                                             DateTimeOffset                   NextUpdate)
        {

            var generator = new X509V2CrlGenerator();

            generator.SetIssuerDN  (X509Name.GetInstance(CACertificate.SubjectName.RawData));
            generator.SetThisUpdate(ThisUpdate.UtcDateTime);
            generator.SetNextUpdate(NextUpdate.UtcDateTime);

            foreach (var entry in RevokedEntries)
            {

                var serial = new BigInteger(1, Convert.FromHexString(entry.SerialNumber));

                if (entry.Reason == X509RevocationReason.Unspecified)
                    generator.AddCrlEntry(serial, entry.RevokedAt.UtcDateTime, (X509Extensions?) null);
                else
                    generator.AddCrlEntry(serial, entry.RevokedAt.UtcDateTime, (Int32) entry.Reason);

            }

            var number = new BigInteger(CRLNumber.ToString(CultureInfo.InvariantCulture));
            generator.AddExtension(X509Extensions.CrlNumber, false, new CrlNumber(number));

            var aki = AuthorityKeyIdentifierOf(CACertificate);
            generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, Asn1Object.FromByteArray(aki.RawData));

            return generator.Generate(new Asn1SignatureFactory("Ed448", CAKey)).GetEncoded();

        }

        /// <summary>
        /// Sign raw data with pure Ed448 (empty context, RFC 8032).
        /// </summary>
        internal static Byte[] SignEd448(Ed448PrivateKeyParameters  Key,
                                         Byte[]                     Data)
        {
            var signer = new Ed448Signer(Array.Empty<Byte>());
            signer.Init(true, Key);
            signer.BlockUpdate(Data, 0, Data.Length);
            return signer.GenerateSignature();
        }

        /// <summary>
        /// Verify a pure Ed448 signature against an X.509 certificate's public key.
        /// </summary>
        public static Boolean VerifyEd448(X509Certificate2  Certificate,
                                          Byte[]            Data,
                                          Byte[]            Signature)
        {

            if (Certificate.PublicKey.Oid.Value != KeyAlgorithm.Ed448OID)
                return false;

            try
            {
                var publicKey = (Ed448PublicKeyParameters) PublicKeyFactory.CreateKey(Certificate.PublicKey.ExportSubjectPublicKeyInfo());
                var verifier  = new Ed448Signer(Array.Empty<Byte>());
                verifier.Init(false, publicKey);
                verifier.BlockUpdate(Data, 0, Data.Length);
                return verifier.VerifySignature(Signature);
            }
            catch (Exception)
            {
                return false;
            }

        }

        /// <summary>
        /// Export an Ed448 leaf certificate, its private key and its intermediate
        /// chain as a password-encrypted PKCS#12 file.
        /// </summary>
        internal static Byte[] ExportEd448Pkcs12(X509Certificate2               Leaf,
                                                 Ed448PrivateKeyParameters      Key,
                                                 IEnumerable<X509Certificate2>  Chain,
                                                 String                         Password,
                                                 Boolean                        Legacy)
        {

            var parser  = new X509CertificateParser();
            var entries = new List<X509CertificateEntry> {
                              new (parser.ReadCertificate(Leaf.RawData))
                          };

            foreach (var ca in Chain)
                entries.Add(new X509CertificateEntry(parser.ReadCertificate(ca.RawData)));

            var builder = new Pkcs12StoreBuilder();
            builder.SetUseDerEncoding(true);

            if (!Legacy)
            {
                builder.SetKeyAlgorithm (NistObjectIdentifiers.IdAes256Cbc, PkcsObjectIdentifiers.IdHmacWithSha256);
                builder.SetCertAlgorithm(NistObjectIdentifiers.IdAes256Cbc, PkcsObjectIdentifiers.IdHmacWithSha256);
            }

            var store = builder.Build();
            var alias = Leaf.GetNameInfo(X509NameType.SimpleName, false);

            store.SetKeyEntry(String.IsNullOrWhiteSpace(alias) ? "certificate" : alias,
                              new AsymmetricKeyEntry(Key),
                              entries.ToArray());

            using var stream = new MemoryStream();
            store.Save(stream, Password.ToCharArray(), new SecureRandom());
            return stream.ToArray();

        }

        #endregion

    }

}
