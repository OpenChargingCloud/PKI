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
using System.Text;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using cloud.charging.open.PKI.Revocation;
using cloud.charging.open.PKI.Transparency;

#endregion

namespace cloud.charging.open.PKI.Issuance
{

    /// <summary>
    /// The certificates this PKI made, and what makes more of them: root CAs,
    /// sub-CAs below them, and server and client certificates below either -
    /// with a key made here, or for the key of a certificate signing request.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A directory - "pki" beside the configuration file - with two files per
    /// certificate, named by its SHA-256 fingerprint: "&lt;id&gt;.crt", the
    /// certificate as PEM, and "&lt;id&gt;.key", its private key as PKCS#8 PEM
    /// where this PKI made the key. And "index.json" beside them, which says
    /// what each of them is for, who asked for it and when, so that a list
    /// does not read every file. A certificate made from a CSR has no key
    /// here: its key never left whoever asked.
    /// </para>
    /// <para>
    /// A private key is kept unencrypted unless it was given a password: then
    /// it is an "ENCRYPTED PRIVATE KEY", PKCS#8 encrypted with AES-256 and a
    /// key derived from the password by PBKDF2 - see <see cref="KeyEncryption"/>.
    /// The password itself is kept nowhere: a CA whose key has one signs only
    /// when it is given again, and the key of a server or a client goes out
    /// as it is kept, for whoever has it to open with the password. Either
    /// way, the file system guards the keys too: on Linux and macOS they are
    /// written readable by their owner alone. Whoever can read this directory
    /// can sign as every CA in it whose key has no password.
    /// </para>
    /// <para>
    /// Beside them, in "transparency", the certificate transparency log of
    /// the PKI - see <see cref="TransparencyLog"/>. Every certificate is
    /// written to it before it is kept anywhere else, so that there is none
    /// the log does not have; a certificate the log could not take is not
    /// kept, and a deleted one stays in the log.
    /// </para>
    /// <para>
    /// And in "revocation", what it revoked: a CRL per CA, and an OCSP
    /// responder per CA - see PKIStore.Revocation.cs.
    /// </para>
    /// <para>
    /// Everything that changes the store does so under one lock, and writes
    /// the index through a temporary file moved into place, so that a
    /// process dying mid-write leaves the old index behind and not half of
    /// the new one. A change the disk refuses is undone - files written for it
    /// are deleted again - and said as such, with <c>NotSaved</c>.
    /// </para>
    /// </remarks>
    public sealed partial class PKIStore : IDisposable
    {

        #region Data

        /// <summary>
        /// The name of the index beside the certificates.
        /// </summary>
        public const   String  IndexFileName       = "index.json";

        /// <summary>
        /// The name of the directory of the transparency log, beside the
        /// certificates.
        /// </summary>
        public const   String  TransparencyDirectory  = "transparency";

        /// <summary>
        /// The longest a certificate may be made for: a hundred years, which
        /// is more than any root anybody uses and less than X.509 can write.
        /// </summary>
        public const   Int32   MaxValidityDays     = 36_500;

        /// <summary>
        /// How far back a certificate's validity begins: five minutes before
        /// it was made, so that a machine whose clock is a little behind this
        /// one does not find it "not yet valid" for the first minutes of its
        /// life.
        /// </summary>
        public static readonly TimeSpan  ClockSkew  = TimeSpan.FromMinutes(5);

        /// <summary>
        /// The shortest password a private key may be given: a password is
        /// optional, but one of three letters protects nothing.
        /// </summary>
        public const   Int32   MinKeyPasswordLength  = 8;

        /// <summary>
        /// How a private key with a password is encrypted: PKCS#8 with
        /// AES-256-CBC, its key derived from the password by PBKDF2 with
        /// SHA-256 and 600,000 iterations - what OWASP asks of PBKDF2 with
        /// SHA-256 - so that openssl and every TLS stack can open it.
        /// </summary>
        public static readonly PbeParameters  KeyEncryption  = new (PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 600_000);

        private const  String  EncryptedKeyLabel     = "-----BEGIN ENCRYPTED PRIVATE KEY-----";

        private readonly  Object                                 gate          = new();
        private readonly  Dictionary<String, IssuedCertificate>  certificates  = new (StringComparer.OrdinalIgnoreCase);
        private readonly  TimeProvider                           timeProvider;
        private           Boolean                                disposed;

        #endregion

        #region Properties

        /// <summary>
        /// Where the certificates, their keys and the index are.
        /// </summary>
        public String                  Directory    { get; }

        /// <summary>
        /// Where the index is.
        /// </summary>
        public String                  IndexFile
            => Path.Combine(Directory, IndexFileName);

        /// <summary>
        /// What the store passed over when it was read: an entry of the index
        /// whose certificate file is gone, or one it could not read - each
        /// said in a sentence, for the log.
        /// </summary>
        public IReadOnlyList<String>   PassedOver   { get; }

        /// <summary>
        /// The certificate transparency log of this PKI: every certificate it
        /// signed, deleted or not.
        /// </summary>
        public TransparencyLog         Transparency            { get; }

        /// <summary>
        /// How many certificates of the store the log did not have when it was
        /// read, and took in then: every one of them, where the log was made
        /// at that start.
        /// </summary>
        public Int32                   TakenIntoTheLog         { get; }

        /// <summary>
        /// How many certificates are in it.
        /// </summary>
        public Int32 Count
        {
            get
            {
                lock (gate)
                    return certificates.Count;
            }
        }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The store in the given directory, made where there is none yet.
        /// </summary>
        /// <param name="Directory">Where the certificates, their keys and the index are.</param>
        /// <param name="TimeProvider">The clock, or null for the system one.</param>
        public PKIStore(String         Directory,
                        TimeProvider?  TimeProvider   = null)
        {

            this.Directory     = Path.GetFullPath(Directory);
            this.timeProvider  = TimeProvider ?? TimeProvider.System;

            System.IO.Directory.CreateDirectory(this.Directory);

            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(this.Directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            var passedOver = new List<String>();

            if (File.Exists(IndexFile))
            {

                JArray index;

                try
                {
                    // Dates as the text they were written as: Json.NET would
                    // otherwise make every one of them a DateTime of this
                    // machine's zone, and its text again without the fraction
                    // of a second it was written with.
                    using var reader = new JsonTextReader(new StringReader(File.ReadAllText(IndexFile))) {
                                           DateParseHandling = DateParseHandling.None
                                       };

                    index = JArray.Load(reader);
                }
                catch (Exception e)
                {
                    throw new InvalidOperationException($"The index of the PKI, '{IndexFile}', could not be read: {e.Message} Repair it, or move it away to start with an empty PKI.");
                }

                foreach (var entry in index)
                {

                    var certificate = IssuedCertificate.TryParse(entry);

                    if (certificate is null)
                    {
                        passedOver.Add($"An entry of '{IndexFile}' could not be read and was passed over: {entry.ToString(Formatting.None)}");
                        continue;
                    }

                    if (!File.Exists(CertificateFile(certificate.Id)))
                    {
                        passedOver.Add($"The {certificate.Profile.InWords()} '{certificate.CommonName}' ({certificate.Id}) has no file '{CertificateFile(certificate.Id)}' any more, and was passed over.");
                        continue;
                    }

                    // The key is what is on the disk, not what the index says:
                    // a key somebody moved away is a CA that can sign no more.
                    var keyFile = KeyFile(certificate.Id);

                    certificates[certificate.Id] = certificate with {
                                                       HasPrivateKey  = File.Exists(keyFile),
                                                       KeyEncrypted   = File.Exists(keyFile) && IsEncrypted(File.ReadAllText(keyFile))
                                                   };

                }

            }

            LoadRevocations(passedOver);

            #region The transparency log, with every certificate of the store in it

            Transparency = new TransparencyLog(Path.Combine(this.Directory, TransparencyDirectory), this.timeProvider);

            foreach (var problem in Transparency.Problems)
                passedOver.Add($"Transparency log: {problem}");

            // Those it does not have yet - all of them, where the log is new
            // - in the order they were made, so that a CA is in it before
            // what it signed.
            var notInTheLog = certificates.Values.
                                           Where  (certificate => Transparency.Find(certificate.Id) is null).
                                           OrderBy(certificate => certificate.CreatedAt).
                                           ToList();

            foreach (var certificate in notInTheLog)
            {

                using var x509   = Load(certificate.Id)!;
                var chain        = ChainCertificates(certificate.IssuerId);

                try
                {
                    if (!Transparency.TryAppend(x509, chain, out _, out var error))
                    {
                        passedOver.Add($"Transparency log: the {certificate.Profile.InWords()} '{certificate.CommonName}' ({certificate.Id}) is not in it - {error}");
                        break;
                    }
                }
                finally
                {
                    foreach (var one in chain)
                        one.Dispose();
                }

                TakenIntoTheLog++;

            }

            if (TakenIntoTheLog > 0 && !Transparency.IsNew)
                passedOver.Add($"Transparency log: {TakenIntoTheLog} certificate(s) of the store were not in it, and were taken in now - " +
                                "with the time of this start, not the time they were made.");

            #endregion

            PassedOver = passedOver;

        }

        #endregion

        #region Dispose()

        /// <summary>
        /// Release the OCSP responder keys and certificates and the signing
        /// key of the transparency log.
        /// </summary>
        public void Dispose()
        {

            lock (gate)
            {

                if (disposed)
                    return;

                disposed = true;

                DisposeRevocation();
                Transparency.Dispose();

            }

        }

        #endregion


        #region Reading

        /// <summary>
        /// Every certificate, the newest first - or those whose common name
        /// holds the given text, whatever its case, and those of the given
        /// profile.
        /// </summary>
        public IReadOnlyList<IssuedCertificate> Find(String?              CommonName  = null,
                                                     CertificateProfile?  Profile     = null)
        {

            lock (gate)
            {
                return certificates.Values.
                           Where  (certificate => String.IsNullOrWhiteSpace(CommonName) ||
                                                  certificate.CommonName.Contains(CommonName.Trim(), StringComparison.OrdinalIgnoreCase)).
                           Where  (certificate => Profile is null || certificate.Profile == Profile).
                           OrderByDescending(certificate => certificate.CreatedAt).
                           ThenBy (certificate => certificate.CommonName, StringComparer.OrdinalIgnoreCase).
                           ToList();
            }

        }

        /// <summary>
        /// One certificate by its SHA-256 fingerprint, in any of the ways a
        /// fingerprint is written - with colons, in capitals - or null.
        /// </summary>
        public IssuedCertificate? Get(String Id)
        {

            lock (gate)
            {
                return certificates.TryGetValue(Normalized(Id), out var certificate)
                           ? certificate
                           : null;
            }

        }

        /// <summary>
        /// The certificates the given CA signed - directly, not further below.
        /// </summary>
        public IReadOnlyList<IssuedCertificate> IssuedBy(String Id)
        {

            var id = Normalized(Id);

            lock (gate)
            {
                return certificates.Values.
                           Where(certificate => certificate.Id != id && id.Equals(certificate.IssuerId, StringComparison.OrdinalIgnoreCase)).
                           ToList();
            }

        }

        /// <summary>
        /// The certificate and every CA above it, up to its root - as far as
        /// this store has them.
        /// </summary>
        public IReadOnlyList<IssuedCertificate> Chain(String Id)
        {

            var chain = new List<IssuedCertificate>();

            lock (gate)
            {

                var next = Get(Id);

                while (next is not null && chain.All(one => one.Id != next.Id))
                {
                    chain.Add(next);
                    next = next.IssuerId is null ? null : Get(next.IssuerId);
                }

            }

            return chain;

        }

        /// <summary>
        /// The certificate as PEM, or null where there is none.
        /// </summary>
        public String? CertificatePEM(String Id)
        {

            var file = CertificateFile(Normalized(Id));

            return Get(Id) is not null && File.Exists(file)
                       ? File.ReadAllText(file)
                       : null;

        }

        /// <summary>
        /// The other chains of a certificate, as PEM: one through each cross
        /// certificate of its issuer - a certificate of this store of the same
        /// subject and key as the issuer, signed by another CA (<see cref="TryCrossSign"/>)
        /// - the certificate first, and without a root; none where its issuer
        /// has no cross certificate. What ACME offers as "alternate" (RFC 8555,
        /// section 7.4.2).
        /// </summary>
        public IReadOnlyList<String> AlternateChainsPEM(String Id)
        {

            if (Get(Id) is not IssuedCertificate certificate || certificate.IssuerId is null || Get(certificate.IssuerId) is not IssuedCertificate issuer)
                return [];

            using var issuerX509 = Load(issuer.Id);

            if (issuerX509 is null)
                return [];

            List<IssuedCertificate> candidates;

            lock (gate)
            {
                candidates = [.. certificates.Values.Where(other => other.Id != issuer.Id && other.Profile.IsCA())];
            }

            var chains = new List<String>();

            foreach (var candidate in candidates.OrderBy(candidate => candidate.Id, StringComparer.Ordinal))
            {

                using var x509 = Load(candidate.Id);

                if (x509 is null ||
                    !x509.SubjectName.RawData.AsSpan().SequenceEqual(issuerX509.SubjectName.RawData) ||
                    !x509.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(issuerX509.PublicKey.ExportSubjectPublicKeyInfo()))
                {
                    continue;
                }

                var builder = new StringBuilder();

                builder.Append(CertificatePEM(certificate.Id)?.TrimEnd()).Append('\n');

                foreach (var above in Chain(candidate.Id).Where(above => above.Profile != CertificateProfile.RootCA || above.Id == candidate.Id))
                    builder.Append(CertificatePEM(above.Id)?.TrimEnd()).Append('\n');

                chains.Add(builder.ToString());

            }

            return chains;

        }

        /// <summary>
        /// The certificate and the sub-CAs above it, as PEM, the certificate
        /// first and without the root: what a TLS server or client presents.
        /// </summary>
        public String? ChainPEM(String Id)
        {

            var chain = Chain(Id).Where(certificate => certificate.Profile != CertificateProfile.RootCA || certificate.Id == Normalized(Id)).ToList();

            if (chain.Count == 0)
                return null;

            var builder = new StringBuilder();

            foreach (var certificate in chain)
                builder.Append(CertificatePEM(certificate.Id)?.TrimEnd()).Append('\n');

            return builder.ToString();

        }

        /// <summary>
        /// The private key as PKCS#8 PEM, as it is kept: encrypted where it
        /// was given a password, unencrypted where not - or null where this PKI
        /// does not have it.
        /// </summary>
        public String? PrivateKeyPEM(String Id)
        {

            var file = KeyFile(Normalized(Id));

            return Get(Id) is not null && File.Exists(file)
                       ? File.ReadAllText(file)
                       : null;

        }

        /// <summary>
        /// The certificate itself, or null.
        /// </summary>
        public X509Certificate2? Load(String Id)
        {

            var pem = CertificatePEM(Id);

            return pem is null
                       ? null
                       : X509Certificate2.CreateFromPem(pem);

        }

        #endregion


        #region TryRemove(Id, WithIssued, out Removed, out Error, out NotFound, out NotSaved)

        /// <summary>
        /// Delete a certificate for good - its file, its key and its entry -
        /// and, where it is a CA and <paramref name="WithIssued"/> says so,
        /// everything it signed, all the way down.
        /// </summary>
        /// <remarks>
        /// A CA that signed certificates still in the store is not deleted on
        /// its own: what it signed would be left with an issuer nobody can
        /// look up, and nothing could ever sign below it again. Deleting is
        /// not revoking - a certificate that went out is still believed by
        /// whoever believes its root - and nothing here pretends otherwise.
        /// </remarks>
        public Boolean TryRemove(String                                                  Id,
                                 Boolean                                                 WithIssued,
                                 [NotNullWhen(true)]  out IReadOnlyList<IssuedCertificate>?  Removed,
                                 [NotNullWhen(false)] out String?                        Error,
                                 out Boolean                                             NotFound,
                                 out Boolean                                             NotSaved)
        {

            Removed   = null;
            Error     = null;
            NotFound  = false;
            NotSaved  = false;

            lock (gate)
            {

                var certificate = Get(Id);

                if (certificate is null)
                {
                    NotFound = true;
                    Error    = $"There is no certificate '{Id}' in this PKI.";
                    return false;
                }

                // Everything below it, the deepest first, so that a run that
                // stops halfway leaves no certificate without its issuer.
                var below = new List<IssuedCertificate>();
                var queue = new Queue<IssuedCertificate>([ certificate ]);

                while (queue.TryDequeue(out var next))
                {
                    foreach (var issued in IssuedBy(next.Id))
                    {
                        if (below.All(one => one.Id != issued.Id))
                        {
                            below.Add(issued);
                            queue.Enqueue(issued);
                        }
                    }
                }

                if (below.Count > 0 && !WithIssued)
                {
                    Error = $"The {certificate.Profile.InWords()} '{certificate.CommonName}' signed {below.Count} certificate(s) still in this PKI. " +
                             "Delete them first, or delete it with everything it signed.";
                    return false;
                }

                var removed = below.AsEnumerable().Reverse().Append(certificate).ToList();
                var before  = new Dictionary<String, IssuedCertificate>(certificates, StringComparer.OrdinalIgnoreCase);

                foreach (var one in removed)
                    certificates.Remove(one.Id);

                if (!TryWriteIndex(out var writeError))
                {

                    certificates.Clear();

                    foreach (var (id, one) in before)
                        certificates[id] = one;

                    NotSaved = true;
                    Error    = $"Nothing was deleted: the index '{IndexFile}' could not be written - {writeError}";
                    return false;

                }

                // The index no longer names them; a file that cannot be deleted
                // now is one the next look at the directory finds without an
                // entry, and a key left behind is still said in the log.
                var leftBehind = new List<String>();

                foreach (var one in removed)
                {
                    foreach (var file in new[] { KeyFile(one.Id), CertificateFile(one.Id) })
                    {
                        try
                        {
                            if (File.Exists(file))
                                File.Delete(file);
                        }
                        catch (Exception)
                        {
                            leftBehind.Add(file);
                        }
                    }
                }

                ForgetRevocationOf(removed);

                Removed = removed;
                Error   = leftBehind.Count > 0
                              ? $"Deleted from the index, but these files could not be deleted: {String.Join(", ", leftBehind)}"
                              : null;

                return true;

            }

        }

        #endregion

        #region TryChangeKeyPassword(Id, Password, NewPassword, out Certificate, out Error, out NotFound, out NotSaved)

        /// <summary>
        /// Give the private key of a certificate a password, another one, or
        /// none any more: the key is opened with the password it has - none,
        /// where it has none - and kept anew, encrypted with the new one, or
        /// unencrypted where that is null.
        /// </summary>
        /// <remarks>
        /// The key file is replaced through a temporary file moved into place,
        /// so that a process dying mid-write leaves the old key behind and not
        /// half of the new one. Whether a key is encrypted is read from its
        /// file at every start, so an index that cannot be written afterwards
        /// is said again correctly then.
        /// </remarks>
        /// <param name="Id">The certificate whose key it is.</param>
        /// <param name="Password">The password the key has now; null where it has none.</param>
        /// <param name="NewPassword">The password it is to have; null for none.</param>
        public Boolean TryChangeKeyPassword(String                                        Id,
                                            String?                                       Password,
                                            String?                                       NewPassword,
                                            [NotNullWhen(true)]  out IssuedCertificate?   Certificate,
                                            [NotNullWhen(false)] out String?              Error,
                                            out Boolean                                   NotFound,
                                            out Boolean                                   NotSaved)
        {

            Certificate  = null;
            NotFound     = false;
            NotSaved     = false;

            if (!KeyPasswordIsFine(NewPassword, out Error))
                return false;

            lock (gate)
            {

                var certificate = Get(Id);

                if (certificate is null)
                {
                    NotFound = true;
                    Error    = $"There is no certificate '{Id}' in this PKI.";
                    return false;
                }

                var keyPEM = PrivateKeyPEM(certificate.Id);

                if (keyPEM is null)
                {
                    NotFound = true;
                    Error    = certificate.FromCSR
                                   ? $"'{certificate.CommonName}' was signed for a CSR: its private key never was here."
                                   : $"The private key of '{certificate.CommonName}' is not in this PKI any more.";
                    return false;
                }

                using var x509 = Load(certificate.Id)!;

                if (!TryLoadKey(keyPEM, x509.PublicKey, Password, out var key, out var keyError))
                {
                    Error = $"The password of the private key of the {certificate.Profile.InWords()} '{certificate.CommonName}' was not changed: {keyError}";
                    return false;
                }

                var keyFile    = KeyFile(certificate.Id);
                var temporary  = keyFile + ".tmp";

                using (key)
                {
                    try
                    {
                        TryDelete(temporary);
                        WritePrivately(temporary, KeyPEM(key, NewPassword));
                        File.Move(temporary, keyFile, overwrite: true);
                    }
                    catch (Exception e)
                    {
                        TryDelete(temporary);
                        NotSaved = true;
                        Error    = $"The private key could not be written to '{Directory}', and was left as it was: {e.Message}";
                        return false;
                    }
                }

                var changed = certificate with { KeyEncrypted = NewPassword is not null };

                certificates[certificate.Id] = changed;

                // The key file is what counts, and what the next start reads.
                TryWriteIndex(out _);

                Certificate = changed;
                return true;

            }

        }

        #endregion


        #region (private) TryKeep(...)

        /// <summary>
        /// Write a certificate and its key, where there is one, and name it in
        /// the index - or none of the three, and why not.
        /// </summary>
        private Boolean TryKeep(X509Certificate2                              Certificate,
                                SigningKey?                                   PrivateKey,
                                String?                                       KeyPassword,
                                CertificateProfile                            Profile,
                                String?                                       IssuerId,
                                Int32?                                        PathLength,
                                Boolean                                       FromCSR,
                                String?                                       CreatedBy,
                                V2GDomain?                                    V2G,
                                ISO15118Version?                              V2GVersion,
                                [NotNullWhen(true)]  out IssuedCertificate?   Issued,
                                [NotNullWhen(false)] out String?              Error,
                                out Boolean                                   NotSaved)
        {

            Issued    = null;
            Error     = null;
            NotSaved  = false;

            var id = Certificate.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();

            var entry = new IssuedCertificate(
                            Id:                       id,
                            Profile:                  Profile,
                            CommonName:               Certificate.GetNameInfo(X509NameType.SimpleName, false),
                            Subject:                  Certificate.Subject,
                            Issuer:                   Certificate.Issuer,
                            IssuerId:                 IssuerId,
                            SerialNumber:             Certificate.SerialNumber,
                            NotBefore:                new DateTimeOffset(Certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero),
                            NotAfter:                 new DateTimeOffset(Certificate.NotAfter. ToUniversalTime(), TimeSpan.Zero),
                            KeyAlgorithm:             KeyAlgorithm.Of(Certificate.PublicKey)?.Name ?? KeyAlgorithm.Describe(Certificate.PublicKey),
                            SubjectAlternativeNames:  AlternativeNames.Of(Certificate),
                            PathLength:               PathLength,
                            HasPrivateKey:            PrivateKey is not null,
                            KeyEncrypted:             PrivateKey is not null && KeyPassword is not null,
                            FromCSR:                  FromCSR,
                            CreatedAt:                timeProvider.GetUtcNow(),
                            CreatedBy:                CreatedBy,
                            V2G:                      V2G,
                            V2GVersion:               V2G is not null ? (V2GVersion ?? ISO15118Version.V2) : null
                        );

            lock (gate)
            {

                if (certificates.ContainsKey(id))
                {
                    Error = $"This PKI has the certificate {id} already.";
                    return false;
                }

                // Deleted while this was being signed: kept, it would be a
                // certificate below an issuer nobody can look up.
                if (IssuerId is not null && !certificates.ContainsKey(IssuerId))
                {
                    Error = "Its CA was deleted while it was being signed, and it was not kept.";
                    return false;
                }

                // In the log before it is anywhere else: a certificate the log
                // could not take is not kept, and one the log took and the
                // disk then refused is in the log all the same - it was
                // signed, which is what the log says.
                var chain = ChainCertificates(IssuerId);

                try
                {
                    if (!Transparency.TryAppend(Certificate, chain, out _, out var logError))
                    {
                        NotSaved = true;
                        Error    = $"Nothing was kept: {logError}";
                        return false;
                    }
                }
                finally
                {
                    foreach (var one in chain)
                        one.Dispose();
                }

                var written = new List<String>();

                try
                {

                    if (PrivateKey is not null)
                    {
                        WritePrivately(KeyFile(id), KeyPEM(PrivateKey, KeyPassword));
                        written.Add(KeyFile(id));
                    }

                    File.WriteAllText(CertificateFile(id), Certificate.ExportCertificatePem() + "\n");
                    written.Add(CertificateFile(id));

                }
                catch (Exception e)
                {

                    foreach (var file in written)
                        TryDelete(file);

                    NotSaved = true;
                    Error    = $"The certificate could not be written to '{Directory}': {e.Message}";
                    return false;

                }

                certificates[id] = entry;

                if (!TryWriteIndex(out var writeError))
                {

                    certificates.Remove(id);

                    foreach (var file in written)
                        TryDelete(file);

                    NotSaved = true;
                    Error    = $"The index '{IndexFile}' could not be written, and nothing was kept: {writeError}";
                    return false;

                }

            }

            Issued = entry;
            return true;

        }

        #endregion

        #region (private) TryWriteIndex(out Error)

        /// <summary>
        /// The index, through a temporary file moved into place. Called under
        /// the lock.
        /// </summary>
        private Boolean TryWriteIndex([NotNullWhen(false)] out String? Error)
        {

            Error = null;

            var temporary = IndexFile + ".tmp";

            try
            {

                var index = new JArray(certificates.Values.
                                                    OrderBy(certificate => certificate.CreatedAt).
                                                    Select (certificate => certificate.ToJSON()));

                File.WriteAllText(temporary, index.ToString(Formatting.Indented));
                File.Move(temporary, IndexFile, overwrite: true);

                return true;

            }
            catch (Exception e)
            {
                TryDelete(temporary);
                Error = e.Message;
                return false;
            }

        }

        #endregion


        #region (private) Warn(Problems)

        private void Warn(IEnumerable<String> Problems)
        {
            foreach (var problem in Problems)
                OnWarning?.Invoke(problem);
        }

        #endregion

        #region (private) ChainCertificates(IssuerId)

        /// <summary>
        /// The CA of the given id and every one above it up to its root, read
        /// from their files: what the log is told of a certificate's chain.
        /// </summary>
        private List<X509Certificate2> ChainCertificates(String? IssuerId)

            => IssuerId is null
                   ? []
                   : Chain(IssuerId).Select(one => Load(one.Id)).OfType<X509Certificate2>().ToList();

        #endregion

        #region (private) Files

        private String CertificateFile(String Id)
            => Path.Combine(Directory, Id + ".crt");

        private String KeyFile(String Id)
            => Path.Combine(Directory, Id + ".key");

        /// <summary>
        /// A fingerprint as the store spells it: lower case, without colons,
        /// spaces or dashes.
        /// </summary>
        public static String Normalized(String Id)

            => new String(Id.Where(Uri.IsHexDigit).ToArray()).ToLowerInvariant();

        /// <summary>
        /// A file only its owner may read, where the system can say so.
        /// </summary>
        private static void WritePrivately(String FileName, String Text)
        {

            if (OperatingSystem.IsWindows())
            {
                File.WriteAllText(FileName, Text);
                return;
            }

            using var stream = new FileStream(FileName, new FileStreamOptions {
                                                         Mode            = FileMode.CreateNew,
                                                         Access          = FileAccess.Write,
                                                         UnixCreateMode  = UnixFileMode.UserRead | UnixFileMode.UserWrite
                                                     });

            using var writer = new StreamWriter(stream);
            writer.Write(Text);

        }

        private static void TryDelete(String FileName)
        {
            try
            {
                if (File.Exists(FileName))
                    File.Delete(FileName);
            }
            catch (Exception)
            { }
        }

        #endregion

    }

}
