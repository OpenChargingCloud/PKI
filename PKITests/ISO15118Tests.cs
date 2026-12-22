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

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;
using Org.BouncyCastle.Pkcs;

using cloud.charging.open.PKI.Issuance;
using cloud.charging.open.PKI.Revocation;
using cloud.charging.open.PKI.Transparency;

#endregion

namespace cloud.charging.open.PKI.Tests
{

    /// <summary>
    /// The certificates of ISO 15118-2, Plug &amp; Charge: a V2G root, the two
    /// sub-CAs of a charging station operator and its SECC certificate, made
    /// as the profiles have them - and what they have not refused.
    /// </summary>
    public class ISO15118Tests
    {

        #region Data

        private String     directory  = "";
        private PKIStore?  store;

        #endregion

        #region Setup / TearDown

        [SetUp]
        public void Setup()
        {

            directory  = Path.Combine(Path.GetTempPath(), "pki-v2g-" + Guid.NewGuid().ToString("N")[..12]);
            store      = new PKIStore(directory);

            // Revocation asked for, as a V2G PKI is: its CRL and its responder
            // count towards the 800 bytes.
            Assert.That(RevocationAddresses.TryParse("https://pki.charging.example.org", "api", out var addresses, out var error), Is.True, error);
            store.Addresses = addresses;

        }

        [TearDown]
        public void TearDown()
        {
            store?.Dispose();
            store = null;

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

        private IssuedCertificate Root(String CommonName, V2GDomain Domain)
        {
            Assert.That(store!.TryCreateRootCA(new SubjectName(CommonName, "OpenChargingCloud", null, "DE"), KeyAlgorithm.ECC_P256, 3650, null, null, null,
                                               out var root, out var error, out _, Domain), Is.True, error);
            return root!;
        }

        private IssuedCertificate Below(IssuedCertificate Issuer, CertificateProfile Profile, String CommonName, V2GDomain Domain, Int32 Days = 365)
        {
            Assert.That(store!.TryIssue(Issuer.Id, null, Profile, new SubjectName(CommonName, "OpenChargingCloud", null, "DE"), KeyAlgorithm.ECC_P256, Days, [], null, null, null,
                                        out var certificate, out var error, out _, Domain), Is.True, error);
            return certificate!;
        }

        private String? Refused(IssuedCertificate Issuer, CertificateProfile Profile, SubjectName Subject, V2GDomain? Domain,
                                KeyAlgorithm? Key = null, IReadOnlyList<String>? Names = null, Int32? PathLength = null)
        {
            Assert.That(store!.TryIssue(Issuer.Id, null, Profile, Subject, Key ?? KeyAlgorithm.ECC_P256, 30, Names ?? [], PathLength, null, null,
                                        out _, out var error, out _, Domain), Is.False);
            return error;
        }

        /// <summary>
        /// The attributes of a distinguished name in the order they are
        /// written, each as "type=value".
        /// </summary>
        private static List<String> Attributes(X500DistinguishedName Name)

            => Name.EnumerateRelativeDistinguishedNames(reversed: false).
                    Select(part => $"{part.GetSingleElementType().FriendlyName ?? part.GetSingleElementType().Value}={part.GetSingleElementValue()}").
                    ToList();

        private static X509KeyUsageExtension KeyUsage(X509Certificate2 Certificate)
            => Certificate.Extensions.OfType<X509KeyUsageExtension>().Single();

        private static X509BasicConstraintsExtension BasicConstraints(X509Certificate2 Certificate)
            => Certificate.Extensions.OfType<X509BasicConstraintsExtension>().Single();

        #endregion


        #region AV2GChainIsMadeAsISO15118HasIt()

        [Test]
        public void AV2GChainIsMadeAsISO15118HasIt()
        {

            var root  = Root("V2G Root CA", V2GDomain.V2G);
            var sub1  = Below(root, CertificateProfile.SubCA,  "CPO Sub-CA 1", V2GDomain.V2G, 1460);
            var sub2  = Below(sub1, CertificateProfile.SubCA,  "CPO Sub-CA 2", V2GDomain.V2G);
            var secc  = Below(sub2, CertificateProfile.Server, "DE*ABC*E1234567*1", V2GDomain.CPO, 60);

            using var rootCertificate  = store!.Load(root.Id)!;
            using var sub1Certificate  = store.Load(sub1.Id)!;
            using var sub2Certificate  = store.Load(sub2.Id)!;
            using var seccCertificate  = store.Load(secc.Id)!;

            Assert.Multiple(() => {

                #region Every one: P-256 and SHA-256, the domain first, and 800 bytes at most

                foreach (var certificate in new[] { rootCertificate, sub1Certificate, sub2Certificate, seccCertificate })
                {
                    Assert.That(certificate.SignatureAlgorithm.Value,                          Is.EqualTo("1.2.840.10045.4.3.2"), "ecdsa-with-SHA256");
                    Assert.That(certificate.GetECDsaPublicKey()!.ExportParameters(false).Curve.Oid.Value, Is.EqualTo("1.2.840.10045.3.1.7"), "secp256r1");
                    Assert.That(certificate.RawData.Length,                                    Is.LessThanOrEqualTo(ISO15118.MaxCertificateSize));
                    Assert.That(certificate.Extensions[Precertificate.SCTListOID],             Is.Null, "no signed certificate timestamps");
                    Assert.That(certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>(), Is.Empty, "no extended key usage");
                    Assert.That(certificate.Extensions["2.5.29.17"],                           Is.Null, "no alternative names");
                    Assert.That(KeyUsage(certificate).Critical,                                Is.True);
                    Assert.That(BasicConstraints(certificate).Critical,                        Is.True);
                }

                Assert.That(Attributes(rootCertificate.SubjectName),   Is.EqualTo(new[] { "0.9.2342.19200300.100.1.25=V2G", "C=DE", "O=OpenChargingCloud", "CN=V2G Root CA" }).
                                                                          Or.EqualTo(new[] { "DC=V2G", "C=DE", "O=OpenChargingCloud", "CN=V2G Root CA" }),
                            "the domain first, the common name last");
                Assert.That(Attributes(seccCertificate.SubjectName)[0], Does.EndWith("=CPO"));

                #endregion

                #region The root: signs, names no revocation

                Assert.That(KeyUsage(rootCertificate).KeyUsages,                               Is.EqualTo(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign));
                Assert.That(BasicConstraints(rootCertificate).CertificateAuthority,            Is.True);
                Assert.That(rootCertificate.Extensions["2.5.29.31"],                           Is.Null, "a root names no CRL");
                Assert.That(rootCertificate.Extensions["1.3.6.1.5.5.7.1.1"],                   Is.Null, "a root names no responder");

                #endregion

                #region Two sub-CAs, of path length 1 and 0

                Assert.That(BasicConstraints(sub1Certificate).HasPathLengthConstraint,          Is.True);
                Assert.That(BasicConstraints(sub1Certificate).PathLengthConstraint,             Is.EqualTo(1));
                Assert.That(BasicConstraints(sub2Certificate).PathLengthConstraint,             Is.EqualTo(0));
                Assert.That(sub2.PathLength,                                                    Is.EqualTo(0));

                #endregion

                #region The SECC: signs and agrees on keys, and names its CRL and responder

                Assert.That(KeyUsage(seccCertificate).KeyUsages,                               Is.EqualTo(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement));
                Assert.That(BasicConstraints(seccCertificate).CertificateAuthority,            Is.False);
                Assert.That(seccCertificate.Extensions["2.5.29.31"],                           Is.Not.Null, "its CRL");
                Assert.That(seccCertificate.Extensions.OfType<X509AuthorityInformationAccessExtension>().Single().EnumerateOcspUris(), Has.Exactly(1).Items);
                Assert.That(seccCertificate.Extensions.OfType<X509AuthorityInformationAccessExtension>().Single().EnumerateCAIssuersUris(), Is.Empty,
                            "the responder alone: every byte counts");

                Assert.That(secc.V2G,                                                          Is.EqualTo(V2GDomain.CPO));
                Assert.That(secc.Profile,                                                      Is.EqualTo(CertificateProfile.Server));
                Assert.That(secc.InWords,                                                      Is.EqualTo("SECC certificate"));
                Assert.That(sub1.InWords,                                                      Is.EqualTo("V2G sub-CA"));
                Assert.That(store.Transparency.Find(secc.Id)!.IsPrecertificate,                Is.False, "in the log as itself");

                #endregion

            });

            #region The chain holds, as a TLS stack checks it

            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode          = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.RevocationMode     = X509RevocationMode.NoCheck;
            chain.ChainPolicy.CustomTrustStore.Add(rootCertificate);
            chain.ChainPolicy.ExtraStore.AddRange(new[] { sub1Certificate, sub2Certificate });

            Assert.That(chain.Build(seccCertificate), Is.True, String.Join(" ", chain.ChainStatus.Select(status => status.StatusInformation)));

            #endregion

            #region And it is what the next start reads

            using var reopened = new PKIStore(directory);
            var again          = reopened.Get(secc.Id)!;

            Assert.That(again.V2G, Is.EqualTo(V2GDomain.CPO));

            #endregion

        }

        #endregion

        #region AContractCertificateIsSignedForACSRWithItsDomain()

        [Test]
        public void AContractCertificateIsSignedForACSRWithItsDomain()
        {

            var root  = Root("MO Root CA", V2GDomain.MO);
            var sub1  = Below(root, CertificateProfile.SubCA, "MO Sub-CA 1", V2GDomain.MO, 1460);
            var sub2  = Below(sub1, CertificateProfile.SubCA, "MO Sub-CA 2", V2GDomain.MO);

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var rsa = RSA.Create(2048);

            var csr      = new CertificateRequest("CN=DEABCC12345678, O=OpenChargingCloud, C=DE", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
            var asCPO    = new CertificateRequest("DC=CPO, CN=DEABCC12345678",                    key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
            var withRSA  = new CertificateRequest("CN=DEABCC12345678",                            rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequestPem();

            Assert.That(store!.TryIssueFromCSR(sub2.Id, null, CertificateProfile.Client, csr, 300, [], true, null, null,
                                               out var contract, out var error, out _, V2GDomain.MO), Is.True, error);

            using var certificate = store.Load(contract!.Id)!;

            Assert.Multiple(() => {

                Assert.That(Attributes(certificate.SubjectName)[0],    Does.EndWith("=MO"), "the domain added, first");
                Assert.That(Attributes(certificate.SubjectName)[^1],   Is.EqualTo("CN=DEABCC12345678"));
                Assert.That(KeyUsage(certificate).KeyUsages,           Is.EqualTo(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation |
                                                                                  X509KeyUsageFlags.KeyEncipherment  | X509KeyUsageFlags.KeyAgreement));
                Assert.That(contract.InWords,                          Is.EqualTo("contract certificate"));

                Assert.That(store.TryIssueFromCSR(sub2.Id, null, CertificateProfile.Client, asCPO, 300, [], true, null, null,
                                                  out _, out error, out _, V2GDomain.MO), Is.False);
                Assert.That(error,                                     Does.Contain("'CPO'"), "a subject of another domain is not made one of this");

                Assert.That(store.TryIssueFromCSR(sub2.Id, null, CertificateProfile.Client, withRSA, 300, [], true, null, null,
                                                  out _, out error, out _, V2GDomain.MO), Is.False);
                Assert.That(error,                                     Does.Contain("secp256r1"));

            });

        }

        #endregion

        #region WhatISO15118HasNotIsRefused()

        [Test]
        public void WhatISO15118HasNotIsRefused()
        {

            var root     = Root("V2G Root CA", V2GDomain.V2G);
            var sub1     = Below(root, CertificateProfile.SubCA, "CPO Sub-CA 1", V2GDomain.V2G, 1460);
            var sub2     = Below(sub1, CertificateProfile.SubCA, "CPO Sub-CA 2", V2GDomain.V2G);
            var moRoot   = Root("MO Root CA",  V2GDomain.MO);
            var moSub    = Below(root, CertificateProfile.SubCA, "MO Sub-CA 1", V2GDomain.MO);

            Assert.That(store!.TryCreateRootCA(new SubjectName("Plain Root"), KeyAlgorithm.ECC_P256, 365, null, null, null, out var plain, out var error, out _), Is.True, error);

            var station = new SubjectName("DE*ABC*E1234567*1");

            Assert.Multiple(() => {

                Assert.That(store.TryCreateRootCA(new SubjectName("RSA Root"), KeyAlgorithm.RSA_2048, 365, null, null, null, out _, out error, out _, V2GDomain.V2G), Is.False);
                Assert.That(error, Does.Contain("secp256r1"));

                Assert.That(store.TryCreateRootCA(new SubjectName("CPO Root"), KeyAlgorithm.ECC_P256, 365, null, null, null, out _, out error, out _, V2GDomain.CPO), Is.False);
                Assert.That(error, Does.Contain("V2G, MO or OEM"));

                Assert.That(Refused(sub2,   CertificateProfile.Server, station, V2GDomain.CPO, Key: KeyAlgorithm.ECC_P384),  Does.Contain("secp256r1"));
                Assert.That(Refused(sub2,   CertificateProfile.Server, station, V2GDomain.CPO, Names: [ "secc.example.org" ]), Does.Contain("no alternative names"));
                Assert.That(Refused(sub2,   CertificateProfile.Client, station, null),                                       Does.Contain("ISO 15118 only"));
                Assert.That(Refused(plain!, CertificateProfile.SubCA,  station, V2GDomain.V2G),                              Does.Contain("is none"));
                Assert.That(Refused(sub2,   CertificateProfile.SubCA,  station, V2GDomain.V2G),                              Does.Contain("path length is 0"), "two sub-CAs at most");
                Assert.That(Refused(root,   CertificateProfile.SubCA,  station, V2GDomain.V2G, PathLength: 3),               Does.Contain("path length 1"));
                Assert.That(Refused(moSub,  CertificateProfile.Server, station, V2GDomain.CPO),                              Does.Contain("domain V2G"), "a SECC below a CA of V2G");
                Assert.That(Refused(sub2,   CertificateProfile.Client, station, V2GDomain.MO),                               Does.Contain("domain MO"));
                Assert.That(Refused(moRoot, CertificateProfile.SubCA,  station, V2GDomain.CPS),                              Does.Contain("only a V2G root"));
                Assert.That(Refused(sub2,   CertificateProfile.Server, station, V2GDomain.MO),                               Does.Contain("SECC"));

            });

            #region 800 bytes at most

            var longest = new SubjectName(new String('C', 64), new String('O', 64), new String('U', 64), "DE", new String('S', 64), new String('L', 64));

            Assert.That(Refused(sub2, CertificateProfile.Server, longest, V2GDomain.CPO), Does.Contain("800"));
            Assert.That(store.Find(longest.CommonName),                                  Is.Empty, "nothing kept that ISO 15118 does not carry");

            #endregion

        }

        #endregion

        #region OEMProvisioningAndCPSChainsHaveTheirOwnDomainsAndKeyUsages()

        [Test]
        public void OEMProvisioningAndCPSChainsHaveTheirOwnDomainsAndKeyUsages()
        {

            // OEM root -> OEM sub-CA 1 -> OEM sub-CA 2 -> OEM provisioning leaf
            var oemRoot = Root("OEM Root CA", V2GDomain.OEM);
            var oemSub1 = Below(oemRoot, CertificateProfile.SubCA,  "OEM Sub-CA 1", V2GDomain.OEM, 1460);
            var oemSub2 = Below(oemSub1, CertificateProfile.SubCA,  "OEM Sub-CA 2", V2GDomain.OEM);
            var oemLeaf = Below(oemSub2, CertificateProfile.Client, "PCID-0001",    V2GDomain.OEM, 60);

            // V2G root -> CPS sub-CA 1 -> CPS sub-CA 2 -> CPS leaf
            var v2gRoot = Root("V2G Root CA", V2GDomain.V2G);
            var cpsSub1 = Below(v2gRoot, CertificateProfile.SubCA,  "CPS Sub-CA 1", V2GDomain.CPS, 1460);
            var cpsSub2 = Below(cpsSub1, CertificateProfile.SubCA,  "CPS Sub-CA 2", V2GDomain.CPS);
            var cpsLeaf = Below(cpsSub2, CertificateProfile.Client, "CPS-0001",     V2GDomain.CPS, 60);

            using var oemRootCert = store!.Load(oemRoot.Id)!;
            using var oemSub1Cert = store.Load(oemSub1.Id)!;
            using var oemSub2Cert = store.Load(oemSub2.Id)!;
            using var oemLeafCert = store.Load(oemLeaf.Id)!;

            using var v2gRootCert = store.Load(v2gRoot.Id)!;
            using var cpsSub1Cert = store.Load(cpsSub1.Id)!;
            using var cpsSub2Cert = store.Load(cpsSub2.Id)!;
            using var cpsLeafCert = store.Load(cpsLeaf.Id)!;

            Assert.Multiple(() => {
                Assert.That(Attributes(oemLeafCert.SubjectName)[0], Does.EndWith("=OEM"));
                Assert.That(KeyUsage(oemLeafCert).KeyUsages,        Is.EqualTo(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement));
                Assert.That(oemLeafCert.RawData.Length,             Is.LessThanOrEqualTo(ISO15118.MaxCertificateSize));
                Assert.That(oemLeaf.InWords,                        Is.EqualTo("OEM provisioning certificate"));

                Assert.That(Attributes(cpsLeafCert.SubjectName)[0], Does.EndWith("=CPS"));
                Assert.That(KeyUsage(cpsLeafCert).KeyUsages,        Is.EqualTo(X509KeyUsageFlags.DigitalSignature));
                Assert.That(cpsLeafCert.RawData.Length,             Is.LessThanOrEqualTo(ISO15118.MaxCertificateSize));
                Assert.That(cpsLeaf.InWords,                        Is.EqualTo("CPS certificate"));
            });

            using var oemChain = new X509Chain();
            oemChain.ChainPolicy.TrustMode      = X509ChainTrustMode.CustomRootTrust;
            oemChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            oemChain.ChainPolicy.CustomTrustStore.Add(oemRootCert);
            oemChain.ChainPolicy.ExtraStore.AddRange(new[] { oemSub1Cert, oemSub2Cert });
            Assert.That(oemChain.Build(oemLeafCert), Is.True);

            using var cpsChain = new X509Chain();
            cpsChain.ChainPolicy.TrustMode      = X509ChainTrustMode.CustomRootTrust;
            cpsChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            cpsChain.ChainPolicy.CustomTrustStore.Add(v2gRootCert);
            cpsChain.ChainPolicy.ExtraStore.AddRange(new[] { cpsSub1Cert, cpsSub2Cert });
            Assert.That(cpsChain.Build(cpsLeafCert), Is.True);

        }

        #endregion

        #region ServerKeyGenBelowAV2GCAMakesASecp256r1Key()

        [Test]
        public void ServerKeyGenBelowAV2GCAMakesASecp256r1Key()
        {

            var root = Root("V2G Root CA", V2GDomain.V2G);
            var sub1 = Below(root, CertificateProfile.SubCA, "CPO Sub-CA 1", V2GDomain.V2G, 1460);

            using var rsa = RSA.Create(2048);
            var rsaCsr    = new CertificateRequest("CN=DE*ABC*E9999999*1, O=OpenChargingCloud, C=DE", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).
                                CreateSigningRequestPem();

            Assert.That(store!.TryIssueWithKeyFor(sub1.Id, null, CertificateProfile.Server, rsaCsr, 60, "est",
                                                  out var issued, out var privateKey, out var error, out _, V2GDomain.CPO), Is.True, error);

            using var certificate = store.Load(issued!.Id)!;
            using var key         = ECDsa.Create();
            key.ImportPkcs8PrivateKey(privateKey!, out _);

            Assert.Multiple(() => {
                Assert.That(issued.V2G,                              Is.EqualTo(V2GDomain.CPO));
                Assert.That(issued.KeyAlgorithm,                     Is.EqualTo(KeyAlgorithm.ECC_P256.Name));
                Assert.That(Attributes(certificate.SubjectName)[0],  Does.EndWith("=CPO"));
                Assert.That(certificate.RawData.Length,              Is.LessThanOrEqualTo(ISO15118.MaxCertificateSize));
                Assert.That(key.ExportSubjectPublicKeyInfo(),        Is.EqualTo(certificate.PublicKey.ExportSubjectPublicKeyInfo()));
            });

        }

        #endregion

        #region ISO15118_20_Secp521r1ChainValidatesWithEKUAnd1600ByteLimit()

        [Test]
        public void ISO15118_20_Secp521r1ChainValidatesWithEKUAnd1600ByteLimit()
        {

            Assert.That(store!.TryCreateRootCA(new SubjectName("V2G-20 Root CA", "OpenChargingCloud", null, "DE"), KeyAlgorithm.ECC_P521, 3650, null, null, null,
                                               out var root, out var error, out _, V2GDomain.V2G, ISO15118Version.V20), Is.True, error);
            Assert.That(store.TryIssue(root!.Id, null, CertificateProfile.SubCA,  new SubjectName("CPO-20 Sub-CA 1", "OpenChargingCloud", null, "DE"), KeyAlgorithm.ECC_P521, 1460, [], null, null, null,
                                       out var sub1, out error, out _, V2GDomain.V2G), Is.True, error);
            Assert.That(store.TryIssue(sub1!.Id, null, CertificateProfile.SubCA,  new SubjectName("CPO-20 Sub-CA 2", "OpenChargingCloud", null, "DE"), KeyAlgorithm.ECC_P521, 730,  [], null, null, null,
                                       out var sub2, out error, out _, V2GDomain.V2G), Is.True, error);
            Assert.That(store.TryIssue(sub2!.Id, null, CertificateProfile.Server, new SubjectName("DE*ABC*E202020*1", "OpenChargingCloud", null, "DE"), KeyAlgorithm.ECC_P521, 60, [], null, null, null,
                                       out var secc, out error, out _, V2GDomain.CPO), Is.True, error);

            Assert.That(store.TryCreateRootCA(new SubjectName("MO-20 Root CA", "OpenChargingCloud", null, "DE"), KeyAlgorithm.ECC_P521, 3650, null, null, null,
                                              out var moRoot, out error, out _, V2GDomain.MO, ISO15118Version.V20), Is.True, error);
            Assert.That(store.TryIssue(moRoot!.Id, null, CertificateProfile.Client, new SubjectName("DEABCC20202020", "OpenChargingCloud", null, "DE"), KeyAlgorithm.ECC_P521, 60, [], null, null, null,
                                       out var contract, out error, out _, V2GDomain.MO), Is.True, error);

            using var rootCert     = store.Load(root.Id)!;
            using var sub1Cert     = store.Load(sub1.Id)!;
            using var sub2Cert     = store.Load(sub2.Id)!;
            using var seccCert     = store.Load(secc!.Id)!;
            using var contractCert = store.Load(contract!.Id)!;

            Assert.Multiple(() => {

                Assert.That(root.V2GVersion,                                     Is.EqualTo(ISO15118Version.V20));
                Assert.That(sub1.V2GVersion,                                     Is.EqualTo(ISO15118Version.V20));
                Assert.That(secc.V2GVersion,                                     Is.EqualTo(ISO15118Version.V20));
                Assert.That(secc.KeyAlgorithm,                                   Is.EqualTo(KeyAlgorithm.ECC_P521.Name));
                Assert.That(seccCert.SignatureAlgorithm.Value,                   Is.EqualTo("1.2.840.10045.4.3.4"), "ecdsa-with-SHA512");
                Assert.That(seccCert.RawData.Length,                             Is.LessThanOrEqualTo(ISO15118.MaxCertificateSizeV20));
                Assert.That(Attributes(seccCert.SubjectName)[0],                 Does.EndWith("=CPO"));
                Assert.That(KeyUsage(seccCert).KeyUsages,                        Is.EqualTo(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement));
                Assert.That(seccCert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages[0].Value,
                            Is.EqualTo("1.3.6.1.5.5.7.3.1"), "SECC carries TLS serverAuth EKU in ISO 15118-20");
                Assert.That(rootCert.Extensions.OfType<X509EnhancedKeyUsageExtension>(), Is.Empty, "CAs carry no EKU");

                Assert.That(contractCert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages[0].Value,
                            Is.EqualTo("1.3.6.1.5.5.7.3.2"), "MO contract carries TLS clientAuth EKU in ISO 15118-20");

            });

            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode      = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.CustomTrustStore.Add(rootCert);
            chain.ChainPolicy.ExtraStore.AddRange(new[] { sub1Cert, sub2Cert });

            Assert.That(chain.Build(seccCert), Is.True, String.Join(" ", chain.ChainStatus.Select(status => status.StatusInformation)));

            using var reopened = new PKIStore(directory);
            Assert.That(reopened.Get(secc.Id)!.V2GVersion, Is.EqualTo(ISO15118Version.V20));

        }

        #endregion

        #region ISO15118_20_Ed448ChainCSRRevocationOCSPAndPKCS12WorkEndToEnd()

        [Test]
        public void ISO15118_20_Ed448ChainCSRRevocationOCSPAndPKCS12WorkEndToEnd()
        {

            // Encrypted Ed448 Root CA -> Sub-CA 1 -> Sub-CA 2 -> SECC leaf
            const String rootPassword = "ed448-root-secret-password";
            const String newPassword  = "ed448-rotated-secret-password";

            Assert.That(store!.TryCreateRootCA(new SubjectName("V2G-20 Ed448 Root", "OCC", null, "DE"), KeyAlgorithm.Ed448, 3650, null, rootPassword, null,
                                               out var root, out var error, out _, V2GDomain.V2G, ISO15118Version.V20), Is.True, error);

            // Wrong password refused, password rotation works on Ed448 PKCS#8 PEM
            Assert.That(store.TryChangeKeyPassword(root!.Id, "wrong-password", newPassword, out _, out error, out _, out _), Is.False);
            Assert.That(store.TryChangeKeyPassword(root.Id,  rootPassword,     newPassword, out var rotated, out error, out _, out _), Is.True, error);
            Assert.That(rotated!.KeyEncrypted, Is.True);

            Assert.That(store.TryIssue(root.Id, newPassword, CertificateProfile.SubCA, new SubjectName("CPO-20 Ed448 Sub 1", "OCC", null, "DE"), KeyAlgorithm.Ed448, 1460, [], null, null, null,
                                       out var sub1, out error, out _, V2GDomain.V2G), Is.True, error);
            Assert.That(store.TryIssue(sub1!.Id, null, CertificateProfile.SubCA, new SubjectName("CPO-20 Ed448 Sub 2", "OCC", null, "DE"), KeyAlgorithm.Ed448, 730, [], null, null, null,
                                       out var sub2, out error, out _, V2GDomain.V2G), Is.True, error);
            Assert.That(store.TryIssue(sub2!.Id, null, CertificateProfile.Server, new SubjectName("DE*ABC*E448448*1", "OCC", null, "DE"), KeyAlgorithm.Ed448, 60, [], null, null, null,
                                       out var secc, out error, out _, V2GDomain.CPO), Is.True, error);

            using var rootCert = store.Load(root.Id)!;
            using var sub1Cert = store.Load(sub1.Id)!;
            using var sub2Cert = store.Load(sub2.Id)!;
            using var seccCert = store.Load(secc!.Id)!;

            Assert.Multiple(() => {

                Assert.That(root.KeyAlgorithm,                            Is.EqualTo("ed448"));
                Assert.That(secc.KeyAlgorithm,                            Is.EqualTo("ed448"));
                Assert.That(secc.V2GVersion,                              Is.EqualTo(ISO15118Version.V20));
                Assert.That(seccCert.PublicKey.Oid.Value,                 Is.EqualTo(KeyAlgorithm.Ed448OID));
                Assert.That(seccCert.SignatureAlgorithm.Value,            Is.EqualTo(KeyAlgorithm.Ed448OID));
                Assert.That(seccCert.RawData.Length,                      Is.LessThanOrEqualTo(ISO15118.MaxCertificateSizeV20));
                Assert.That(KeyUsage(seccCert).KeyUsages,                 Is.EqualTo(X509KeyUsageFlags.DigitalSignature), "Ed448 is signature-only per RFC 8410");
                Assert.That(seccCert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages[0].Value,
                            Is.EqualTo("1.3.6.1.5.5.7.3.1"));

                Assert.That(BouncyCrypto.VerifyCertificateSignature(rootCert, rootCert), Is.True, "Ed448 root self-signature");
                Assert.That(BouncyCrypto.VerifyCertificateSignature(sub1Cert, rootCert), Is.True, "Ed448 sub1 signed by root");
                Assert.That(BouncyCrypto.VerifyCertificateSignature(sub2Cert, sub1Cert), Is.True, "Ed448 sub2 signed by sub1");
                Assert.That(BouncyCrypto.VerifyCertificateSignature(seccCert, sub2Cert), Is.True, "Ed448 SECC signed by sub2");

            });

            // Ed448 CSR inspection + issuance under an MO Ed448 CA
            Assert.That(store.TryCreateRootCA(new SubjectName("MO-20 Ed448 Root", "OCC", null, "DE"), KeyAlgorithm.Ed448, 3650, null, null, null,
                                              out var moRoot, out error, out _, V2GDomain.MO, ISO15118Version.V20), Is.True, error);

            var ed448Csr = BouncyCrypto.CreateEd448CSRPem(new X500DistinguishedName("CN=DEABCC44844844, O=OCC, C=DE"), out _);

            Assert.That(PKIStore.TryInspectCSR(ed448Csr, out var inspection, out error), Is.True, error);
            Assert.Multiple(() => {
                Assert.That(inspection!.KeyAlgorithm,   Is.EqualTo("ed448"));
                Assert.That(inspection.KeySupported,    Is.True);
                Assert.That(inspection.SignatureValid,  Is.True);
            });

            Assert.That(store.TryIssueFromCSR(moRoot!.Id, null, CertificateProfile.Client, ed448Csr, 60, [], true, null, null,
                                              out var contract, out error, out _, V2GDomain.MO), Is.True, error);

            using var contractCert = store.Load(contract!.Id)!;
            Assert.Multiple(() => {
                Assert.That(KeyUsage(contractCert).KeyUsages, Is.EqualTo(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.NonRepudiation));
                Assert.That(contractCert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages[0].Value,
                            Is.EqualTo("1.3.6.1.5.5.7.3.2"));
            });

            // Ed448 Revocation: CRL + OCSP signed by Ed448 responder
            Assert.That(store.TryRevoke(secc.Id, X509RevocationReason.KeyCompromise, null, "tester", out _, out error, out var warning, out _, out _), Is.True, error);
            Assert.That(warning, Is.Null);

            var crlInfo = store.CRLInfoOf(sub2.Id);
            Assert.That(crlInfo,          Is.Not.Null);
            Assert.That(crlInfo!.Entries, Is.EqualTo(1));

            var ocspRequest  = OCSP.Request(sub2Cert, [ secc.SerialNumber ]);
            var ocspAnswer   = store.AnswerOCSP(ocspRequest);
            Assert.That(OCSP.TryParseResponse(ocspAnswer, out var ocspResponse, out error), Is.True, error);

            using var responderCert = store.ResponderOf(sub2.Id)!;
            Assert.Multiple(() => {
                Assert.That(ocspResponse!.Status,                        Is.EqualTo(OCSPResponseStatus.Successful));
                Assert.That(ocspResponse.Responses.Single().Status,      Is.EqualTo(OCSPCertStatus.Revoked));
                Assert.That(ocspResponse.SignatureAlgorithm,             Is.EqualTo(KeyAlgorithm.Ed448OID));
                Assert.That(ocspResponse.IsSignedBy(responderCert),      Is.True, "Ed448 OCSP signature holds");
                Assert.That(BouncyCrypto.VerifyCertificateSignature(responderCert, sub2Cert), Is.True, "Ed448 responder signed by Ed448 CA");
            });

            // Ed448 PKCS#12 export
            Assert.That(store.TryExportPKCS12(secc.Id, null, "pkcs12-export-pass", false, out var p12, out error, out _), Is.True, error);
            var bcStore = new Pkcs12StoreBuilder().Build();
            using (var ms = new MemoryStream(p12!))
                bcStore.Load(ms, "pkcs12-export-pass".ToCharArray());
            var alias = bcStore.Aliases.Single();
            Assert.That(bcStore.IsKeyEntry(alias), Is.True);
            Assert.That(bcStore.GetCertificateChain(alias).Length, Is.EqualTo(3), "leaf + sub2 + sub1 (no root)");

        }

        #endregion

        #region ISO15118_20_RefusesMixingEditionsAndDisallowedKeysAndSupportsMixed20Keys()

        [Test]
        public void ISO15118_20_RefusesMixingEditionsAndDisallowedKeysAndSupportsMixed20Keys()
        {

            var v2Root = Root("V2G-2 Root", V2GDomain.V2G);

            Assert.That(store!.TryCreateRootCA(new SubjectName("V2G-20 Root", "OCC", null, "DE"), KeyAlgorithm.ECC_P521, 3650, null, null, null,
                                               out var v20Root, out var error, out _, V2GDomain.V2G, ISO15118Version.V20), Is.True, error);

            Assert.Multiple(() => {

                // Disallowed keys per edition
                Assert.That(store.TryCreateRootCA(new SubjectName("Bad 20 P256"), KeyAlgorithm.ECC_P256, 365, null, null, null,
                                                  out _, out error, out _, V2GDomain.V2G, ISO15118Version.V20), Is.False);
                Assert.That(error, Does.Contain("ecc-p521").And.Contain("ed448"));

                Assert.That(store.TryCreateRootCA(new SubjectName("Bad 20 P384"), KeyAlgorithm.ECC_P384, 365, null, null, null,
                                                  out _, out error, out _, V2GDomain.V2G, ISO15118Version.V20), Is.False);

                Assert.That(store.TryCreateRootCA(new SubjectName("Bad 2 P521"), KeyAlgorithm.ECC_P521, 365, null, null, null,
                                                  out _, out error, out _, V2GDomain.V2G, ISO15118Version.V2), Is.False);
                Assert.That(error, Does.Contain("secp256r1"));

                // Mixing 15118-2 and 15118-20 chains is refused
                Assert.That(store.TryIssue(v20Root!.Id, null, CertificateProfile.SubCA, new SubjectName("Wrong V2 Sub"), KeyAlgorithm.ECC_P256, 365, [], null, null, null,
                                           out _, out error, out _, V2GDomain.V2G, ISO15118Version.V2), Is.False);
                Assert.That(error, Does.Contain("ISO 15118-20"));

                Assert.That(store.TryIssue(v2Root.Id, null, CertificateProfile.SubCA, new SubjectName("Wrong V20 Sub"), KeyAlgorithm.ECC_P521, 365, [], null, null, null,
                                           out _, out error, out _, V2GDomain.V2G, ISO15118Version.V20), Is.False);
                Assert.That(error, Does.Contain("ISO 15118-2"));

            });

            // Mixed 15118-20 keys (P-521 root -> Ed448 sub-CA -> P-521 leaf) work cleanly
            Assert.That(store.TryIssue(v20Root!.Id, null, CertificateProfile.SubCA, new SubjectName("Mixed Ed448 Sub"), KeyAlgorithm.Ed448, 730, [], null, null, null,
                                       out var edSub, out error, out _, V2GDomain.V2G), Is.True, error);
            Assert.That(store.TryIssue(edSub!.Id, null, CertificateProfile.Server, new SubjectName("DE*MIX*E521*1"), KeyAlgorithm.ECC_P521, 60, [], null, null, null,
                                       out var p521Leaf, out error, out _, V2GDomain.CPO), Is.True, error);

            using var v20RootCert  = store.Load(v20Root.Id)!;
            using var edSubCert    = store.Load(edSub.Id)!;
            using var p521LeafCert = store.Load(p521Leaf!.Id)!;

            Assert.That(BouncyCrypto.VerifyCertificateSignature(edSubCert,    v20RootCert), Is.True, "Ed448 sub-CA signed by P-521 root");
            Assert.That(BouncyCrypto.VerifyCertificateSignature(p521LeafCert, edSubCert),   Is.True, "P-521 leaf signed by Ed448 sub-CA");

            // A long subject that exceeds 800 bytes fits within ISO 15118-20's 1,600-byte limit
            var longSubject = new SubjectName(new String('C', 64), new String('O', 64), new String('U', 64), "DE", new String('S', 64), new String('L', 64));
            Assert.That(store.TryIssue(edSub.Id, null, CertificateProfile.Server, longSubject, KeyAlgorithm.ECC_P521, 60, [], null, null, null,
                                       out var bigLeaf, out error, out _, V2GDomain.CPO), Is.True, error);
            using var bigCert = store.Load(bigLeaf!.Id)!;
            Assert.That(bigCert.RawData.Length, Is.GreaterThan(ISO15118.MaxCertificateSizeV2).And.LessThanOrEqualTo(ISO15118.MaxCertificateSizeV20));

            // serverkeygen below an Ed448 ISO 15118-20 CA makes an Ed448 key
            using var rsa = RSA.Create(2048);
            var rsaCsr    = new CertificateRequest("CN=DE*MIX*E448*9", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequestPem();
            Assert.That(store.TryIssueWithKeyFor(edSub.Id, null, CertificateProfile.Server, rsaCsr, 60, "est",
                                                 out var keyGenCert, out var keyGenPrivate, out error, out _, V2GDomain.CPO), Is.True, error);
            Assert.That(keyGenCert!.KeyAlgorithm, Is.EqualTo("ed448"));
            Assert.That(keyGenCert.V2GVersion,    Is.EqualTo(ISO15118Version.V20));
            Assert.That(keyGenPrivate,            Is.Not.Empty);

        }

        #endregion

        #region AnEd448CSROfOpenSSL_IsRead_AndNoOtherKeyGetsASecondReading()

        /// <summary>
        /// A CSR as OpenSSL writes it for an Ed448 key ("openssl req -new
        /// -newkey ed448"), which .NET refuses with a NotSupportedException -
        /// and that a CSR of any other key .NET refuses stays refused, without
        /// an exception: here one signed with MD5.
        /// </summary>
        [Test]
        public void AnEd448CSROfOpenSSL_IsRead_AndNoOtherKeyGetsASecondReading()
        {

            const String openSSL = """
            -----BEGIN CERTIFICATE REQUEST-----
            MIHiMGQCAQAwGDEWMBQGA1UEAwwNb3BlbnNzbC1lZDQ0ODBDMAUGAytlcQM6AFMc
            WR75utACSIwbP1RCKJW/0i4Mqe9Pm4G3ba6BXaQI0ASc2IB8LVc/SB17JK7rUVjj
            M1L8va+egKAAMAUGAytlcQNzAAC0MgEWF/+5rKpO164L+dT+YK0frJGbeSkNnBOA
            M3Ud9rH7zXks4EXt6qy5hHYFHe9l7GatZJXcAIqj8vJBnkNUkMDYJK2+Y4o6oZoV
            mmwkgbHCRB2GpbhgIS0YmciPPnA9p6OCZsfkKYRRO8D9f8YPAA==
            -----END CERTIFICATE REQUEST-----
            """;

            Assert.That(PKIStore.TryInspectCSR(openSSL, out var inspection, out var error), Is.True, error);
            Assert.Multiple(() => {
                Assert.That(inspection!.CommonName,     Is.EqualTo("openssl-ed448"));
                Assert.That(inspection.KeyAlgorithm,    Is.EqualTo("ed448"));
                Assert.That(inspection.SignatureValid,  Is.True);
            });

            using var rsa = RSA.Create(2048);

            foreach (var attributes in new Org.BouncyCastle.Asn1.Asn1Set?[] { new Org.BouncyCastle.Asn1.DerSet(), null })
            {

                var md5 = PemEncoding.WriteString(
                              "CERTIFICATE REQUEST",
                              new Org.BouncyCastle.Pkcs.Pkcs10CertificationRequest(
                                  new Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory("MD5WITHRSA", Org.BouncyCastle.Security.PrivateKeyFactory.CreateKey(rsa.ExportPkcs8PrivateKey())),
                                  new Org.BouncyCastle.Asn1.X509.X509Name("CN=md5.example"),
                                  Org.BouncyCastle.Security.PublicKeyFactory.CreateKey(rsa.ExportSubjectPublicKeyInfo()),
                                  attributes
                              ).GetDerEncoded()
                          );

                var read = PKIStore.TryInspectCSR(md5, out var weak, out _);

                Assert.That(read && weak!.SignatureValid, Is.False, $"MD5, attributes: {attributes is not null}");

            }

        }

        #endregion

    }

}
