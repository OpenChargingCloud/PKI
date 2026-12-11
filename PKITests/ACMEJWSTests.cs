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

using System.Buffers.Text;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using NUnit.Framework;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

using org.GraphDefined.Vanaheimr.Hermod.ACME.Server;

#endregion

namespace cloud.charging.open.PKI.Tests
{

    /// <summary>
    /// A JWS of ACME and its "jwk" as a client could get them wrong: whatever
    /// is not as RFC 8555 says is a problem of ACME, 400, and never a 500.
    /// </summary>
    public class ACMEJWSTests
    {

        #region (helpers)

        /// <summary>
        /// The JWK of a fresh key of P-256.
        /// </summary>
        private static JObject P256JWK(Boolean OffTheCurve = false)
        {

            using var key  = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var parameters = key.ExportParameters(false);
            var y          = parameters.Q.Y!;

            // Another y of the same x is off the curve, but for -y.
            if (OffTheCurve)
                y[^1] ^= 0x01;

            return new JObject(
                       new JProperty("kty", "EC"),
                       new JProperty("crv", "P-256"),
                       new JProperty("x",   Base64Url.EncodeToString(parameters.Q.X)),
                       new JProperty("y",   Base64Url.EncodeToString(y))
                   );

        }

        /// <summary>
        /// A flattened JWS of the given protected header, an empty payload and
        /// a signature of nothing: what Parse reads before a key is looked at.
        /// </summary>
        private static JObject JWSOf(JObject Header)

            => new (
                   new JProperty("protected", Base64Url.EncodeToString(Encoding.UTF8.GetBytes(Header.ToString(Formatting.None)))),
                   new JProperty("payload",   ""),
                   new JProperty("signature", Base64Url.EncodeToString(new Byte[64]))
               );

        private static String TypeOf(Action Code)
        {
            try
            {
                Code();
            }
            catch (ACMEProblem problem)
            {
                return problem.Type;
            }
            catch (Exception e)
            {
                return $"{e.GetType().Name}: {e.Message}";
            }
            return "no problem";
        }

        #endregion


        #region A_Point_Off_The_Curve_Is_badPublicKey()

        /// <summary>
        /// S-3: CNG takes a point off its curve when it is imported, and
        /// refuses it only once it is used - which was a 500 on Windows.
        /// </summary>
        [Test]
        public void A_Point_Off_The_Curve_Is_badPublicKey()
        {

            Assert.That(TypeOf(() => ACMEJWS.Check(P256JWK())), Is.EqualTo("no problem"));

            Assert.That(TypeOf(() => ACMEJWS.Check(P256JWK(OffTheCurve: true))), Is.EqualTo("badPublicKey"));

        }

        #endregion

        #region An_alg_That_Is_No_String_Is_badSignatureAlgorithm()

        /// <summary>
        /// S-15: an "alg" of an array, an object or an integer beyond 64 bits
        /// was a 500, read as a string.
        /// </summary>
        [Test]
        public void An_alg_That_Is_No_String_Is_badSignatureAlgorithm()
        {

            foreach (var alg in new JToken[] { new JArray("ES256"),
                                               new JObject(new JProperty("alg", "ES256")),
                                               new JValue(BigInteger.Pow(2, 70)) })
            {

                var header = new JObject(
                                 new JProperty("alg",   alg),
                                 new JProperty("jwk",   P256JWK()),
                                 new JProperty("nonce", "n"),
                                 new JProperty("url",   "https://example.org/acme/new-account")
                             );

                Assert.That(TypeOf(() => ACMEJWS.Parse(JWSOf(header))), Is.EqualTo("badSignatureAlgorithm"), alg.ToString(Formatting.None));

            }

        }

        #endregion

        #region A_Member_Of_The_jwk_That_Is_No_String_Is_badPublicKey()

        /// <summary>
        /// S-15: so a member of the "jwk", as "kty", "crv", "x" or "y".
        /// </summary>
        [Test]
        public void A_Member_Of_The_jwk_That_Is_No_String_Is_badPublicKey()
        {

            foreach (var member in new[] { "kty", "crv", "x", "y" })
            {
                foreach (var value in new JToken[] { new JArray("x"), new JObject(), new JValue(BigInteger.Pow(2, 70)) })
                {

                    var jwk = P256JWK();
                    jwk[member] = value;

                    Assert.That(TypeOf(() => ACMEJWS.Check(jwk)), Is.EqualTo("badPublicKey"), $"{member}: {value.ToString(Formatting.None)}");

                }
            }

        }

        #endregion

        #region (helpers) A JWS of parts as given

        /// <summary>
        /// A header that makes a new account, with a fresh key.
        /// </summary>
        private static JObject NewAccountHeader()

            => new (
                   new JProperty("alg",   "ES256"),
                   new JProperty("jwk",   P256JWK()),
                   new JProperty("nonce", "n"),
                   new JProperty("url",   "https://example.org/acme/new-account")
               );

        private static String B64(String Text)
            => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(Text));

        /// <summary>
        /// The body of a JWS of the given parts, as text.
        /// </summary>
        private static String BodyOf(String Protected, String Payload, String Signature)

            => new JObject(
                   new JProperty("protected", Protected),
                   new JProperty("payload",   Payload),
                   new JProperty("signature", Signature)
               ).ToString(Formatting.None);

        private static String ParsedAs(String Body)
            => TypeOf(() => ACMEJWS.Parse(Body));

        private static readonly String Signature64 = Base64Url.EncodeToString(new Byte[64]);

        #endregion


        #region Base64url_Is_Its_Alphabet_Alone()

        /// <summary>
        /// S-1 and S-14: base64url has no padding, no whitespace and nothing
        /// else - what the CSR of finalize, the certificate of revoke-cert
        /// and every part of a JWS are read with.
        /// </summary>
        [Test]
        public void Base64url_Is_Its_Alphabet_Alone()
        {

            Assert.That(ACMEJWS.Base64UrlDecode("AQID-_8"), Is.EqualTo(new Byte[] { 1, 2, 3, 0xFB, 0xFF }));

            foreach (var text in new[] { "AQ==", "AQ=", "AQI=", "AQ ID", "AQ\nID", "AQ\tID", " AQID", "AQID\r\n", "AQ+/" })
                Assert.That(() => ACMEJWS.Base64UrlDecode(text), Throws.TypeOf<FormatException>(), text);

        }

        #endregion

        #region A_Part_Of_The_JWS_With_Padding_Or_Whitespace_Is_malformed()

        /// <summary>
        /// S-1 and S-14: the protected header, the payload and the signature,
        /// padded or with whitespace in them.
        /// </summary>
        [Test]
        public void A_Part_Of_The_JWS_With_Padding_Or_Whitespace_Is_malformed()
        {

            // A header and a payload whose base64 is padded.
            var header  = NewAccountHeader().ToString(Formatting.None);
            while (Convert.ToBase64String(Encoding.UTF8.GetBytes(header)).EndsWith("==") == false)
                header += " ";

            var padded  = B64(header) + "==";
            var payload = B64("{}");                     // "e30", of one byte padding

            Assert.That(ParsedAs(BodyOf(padded,        payload,        Signature64)),                    Is.EqualTo("malformed"), "the protected header");
            Assert.That(ParsedAs(BodyOf(B64(header),   payload + "=",  Signature64)),                    Is.EqualTo("malformed"), "the payload");
            Assert.That(ParsedAs(BodyOf(B64(header),   payload,        Signature64 + "==")),             Is.EqualTo("malformed"), "the signature");
            Assert.That(ParsedAs(BodyOf(B64(header),   payload,        Signature64[..10] + " "  + Signature64[10..])), Is.EqualTo("malformed"), "a space");
            Assert.That(ParsedAs(BodyOf(B64(header),   payload,        Signature64[..10] + "\n" + Signature64[10..])), Is.EqualTo("malformed"), "a line break");

            Assert.That(ParsedAs(BodyOf(B64(header),   payload,        Signature64)),                    Is.EqualTo("no problem"), "as it should be");

        }

        #endregion

        #region A_Coordinate_Of_The_jwk_With_Padding_Or_Whitespace_Is_badPublicKey()

        /// <summary>
        /// S-1 and S-14: an "x" of the "jwk" padded, or with a space in it.
        /// </summary>
        [Test]
        public void A_Coordinate_Of_The_jwk_With_Padding_Or_Whitespace_Is_badPublicKey()
        {

            foreach (var change in new Func<String, String>[] { x => x + "=", x => x[..5] + " " + x[5..], x => x[..5] + "\n" + x[5..] })
            {
                var jwk = P256JWK();
                jwk["x"] = change(jwk.Value<String>("x")!);
                Assert.That(TypeOf(() => ACMEJWS.Check(jwk)), Is.EqualTo("badPublicKey"), jwk.Value<String>("x"));
            }

        }

        #endregion

        #region A_Critical_Header_Parameter_Or_The_Unencoded_Payload_Option_Is_malformed()

        /// <summary>
        /// S-2: "b64" of RFC 7797, which RFC 8555 forbids, and a critical
        /// parameter of nobody's.
        /// </summary>
        [Test]
        public void A_Critical_Header_Parameter_Or_The_Unencoded_Payload_Option_Is_malformed()
        {

            var unencoded = NewAccountHeader();
            unencoded["b64"]  = false;
            unencoded["crit"] = new JArray("b64");

            var unknown   = NewAccountHeader();
            unknown["nobodys"] = 1;
            unknown["crit"]    = new JArray("nobodys");

            Assert.That(TypeOf(() => ACMEJWS.Parse(JWSOf(unencoded))), Is.EqualTo("malformed"));
            Assert.That(TypeOf(() => ACMEJWS.Parse(JWSOf(unknown))),   Is.EqualTo("malformed"));

        }

        #endregion

        #region A_jwk_And_A_kid_Are_Both_There_Whatever_They_Are()

        /// <summary>
        /// S-16: a "jwk" that is no key beside a "kid", and a "kid" of null
        /// beside a "jwk", are both there all the same.
        /// </summary>
        [Test]
        public void A_jwk_And_A_kid_Are_Both_There_Whatever_They_Are()
        {

            foreach (var jwk in new JToken[] { new JValue(""), new JValue(-1), new JArray(), JValue.CreateNull() })
            {

                var header = NewAccountHeader();
                header["jwk"] = jwk;
                header["kid"] = "https://example.org/acme/acct/1";

                Assert.That(TypeOf(() => ACMEJWS.Parse(JWSOf(header))), Is.EqualTo("malformed"), jwk.ToString(Formatting.None));

            }

            var nullKid = NewAccountHeader();
            nullKid["kid"] = JValue.CreateNull();

            Assert.That(TypeOf(() => ACMEJWS.Parse(JWSOf(nullKid))), Is.EqualTo("malformed"));

        }

        #endregion

        #region What_Is_No_JSON_Text_Is_malformed()

        /// <summary>
        /// S-17: a body or a payload cut short of its closing brace, and a NUL
        /// between tokens.
        /// </summary>
        [Test]
        public void What_Is_No_JSON_Text_Is_malformed()
        {

            var header = B64(NewAccountHeader().ToString(Formatting.None));
            var body   = BodyOf(header, B64("{}"), Signature64);

            Assert.That(ParsedAs(body),                                     Is.EqualTo("no problem"), "as it should be");
            Assert.That(ParsedAs(body[..^1]),                               Is.EqualTo("malformed"), "the body cut short");
            Assert.That(ParsedAs(body.Replace(",", ",\0")),                 Is.EqualTo("malformed"), "a NUL in the body");
            Assert.That(ParsedAs(body + " {}"),                             Is.EqualTo("malformed"), "something after the body");
            Assert.That(ParsedAs(BodyOf(header, B64("{\"a\":1"),  Signature64)), Is.EqualTo("malformed"), "the payload cut short");
            Assert.That(ParsedAs(BodyOf(header, B64("{\0}"),      Signature64)), Is.EqualTo("malformed"), "a NUL in the payload");

            var headerWithNUL = B64(NewAccountHeader().ToString(Formatting.None).Replace(",", ",\0"));
            Assert.That(ParsedAs(BodyOf(headerWithNUL, B64("{}"), Signature64)), Is.EqualTo("malformed"), "a NUL in the protected header");

        }

        #endregion


        #region EdDSA (T-S9 of the PKIConformanceTests)

        // RFC 8037, Appendix A: the example key of Ed25519, its thumbprint.
        private const String RFC8037_D          = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
        private const String RFC8037_X          = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
        private const String RFC8037_Thumbprint = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";

        private static JObject Ed25519JWK(String X, String Crv = "Ed25519")

            => new (
                   new JProperty("kty", "OKP"),
                   new JProperty("crv", Crv),
                   new JProperty("x",   X)
               );

        /// <summary>
        /// A request of new-account signed by the example key of RFC 8037 -
        /// or, signed right but sent with another signature, as given.
        /// </summary>
        private static ACMEJWS EdDSARequest(Func<Byte[], Byte[]>? Spoil = null)
        {

            var header    = new JObject(
                                new JProperty("alg",   "EdDSA"),
                                new JProperty("jwk",   Ed25519JWK(RFC8037_X)),
                                new JProperty("nonce", "n"),
                                new JProperty("url",   "https://example.org/acme/new-account")
                            );

            var protected_ = B64(header.ToString(Formatting.None));
            var payload    = B64("""{"termsOfServiceAgreed":true}""");
            var input      = Encoding.ASCII.GetBytes($"{protected_}.{payload}");

            var signer     = new Ed25519Signer();
            signer.Init(true, new Ed25519PrivateKeyParameters(Base64Url.DecodeFromChars(RFC8037_D), 0));
            signer.BlockUpdate(input, 0, input.Length);

            var signature  = signer.GenerateSignature();

            return ACMEJWS.Parse(BodyOf(protected_, payload, Base64Url.EncodeToString(Spoil?.Invoke(signature) ?? signature)));

        }

        /// <summary>
        /// RFC 8555, section 6.2: a server SHOULD take EdDSA of Ed25519 (RFC
        /// 8037) - a request signed by the example key of RFC 8037 holds by
        /// its "jwk", and one of another signature does not; and EdDSA is
        /// among the algorithms of badSignatureAlgorithm.
        /// </summary>
        [Test]
        public void A_Request_Of_EdDSA_Holds_By_Its_Key_Of_Ed25519()
        {

            var request = EdDSARequest();

            Assert.Multiple(() => {
                Assert.That(ACMEJWS.Algorithms,                                                    Does.Contain("EdDSA"));
                Assert.That(TypeOf(() => ACMEJWS.Check(request.JWK!)),                             Is.EqualTo("no problem"));
                Assert.That(request.SignedBy(request.JWK!),                                        Is.True,  "signed by its key");
                Assert.That(EdDSARequest(signature => { signature[5] ^= 0x01; return signature; }).SignedBy(request.JWK!),
                                                                                                   Is.False, "a signature spoilt");
                Assert.That(EdDSARequest(signature => signature[..63]).SignedBy(request.JWK!),     Is.False, "a signature of 63 bytes");
                Assert.That(TypeOf(() => request.SignedBy(P256JWK())),                             Is.EqualTo("badPublicKey"), "EdDSA by a key of EC");
            });

        }

        /// <summary>
        /// RFC 8037, section 2, and Appendix A.3: the thumbprint of a JWK of
        /// Ed25519 is of "crv", "kty" and "x" - and the key of a CSR of
        /// Ed25519 has the same (RFC 8410), so that it is told from the
        /// account's (RFC 8555, section 11.1).
        /// </summary>
        [Test]
        public void The_Thumbprint_Of_A_Key_Of_Ed25519_Is_That_Of_RFC_8037()
        {

            var publicKey = new System.Security.Cryptography.X509Certificates.PublicKey(
                                new Oid("1.3.101.112"),
                                new AsnEncodedData([]),
                                new AsnEncodedData(Base64Url.DecodeFromChars(RFC8037_X)));

            Assert.Multiple(() => {
                Assert.That(ACMEJWS.Thumbprint(Ed25519JWK(RFC8037_X)),            Is.EqualTo(RFC8037_Thumbprint));
                Assert.That(ACMEJWS.JWKOf(publicKey) is JObject jwk ? ACMEJWS.Thumbprint(jwk) : null,
                                                                                  Is.EqualTo(RFC8037_Thumbprint));
            });

        }

        /// <summary>
        /// A key of OKP this server does not take is badPublicKey, never a
        /// 500: Ed448 (RFC 8555 asks for Ed25519 alone), an "x" of other than
        /// 32 bytes, and 32 bytes that are no point of the curve.
        /// </summary>
        [Test]
        public void A_Key_Of_OKP_That_Is_No_Key_Of_Ed25519_Is_badPublicKey()
        {

            // A y of 2^255 - 1, beyond p = 2^255 - 19: no encoding of a point
            // (RFC 8032, section 5.1.3, step 1).
            var noPoint = Enumerable.Repeat((Byte) 0xFF, 31).Append((Byte) 0x7F).ToArray();

            Assert.Multiple(() => {
                Assert.That(TypeOf(() => ACMEJWS.Check(Ed25519JWK(RFC8037_X, "Ed448"))),                                       Is.EqualTo("badPublicKey"), "Ed448");
                Assert.That(TypeOf(() => ACMEJWS.Check(Ed25519JWK(RFC8037_X, "X25519"))),                                      Is.EqualTo("badPublicKey"), "X25519");
                Assert.That(TypeOf(() => ACMEJWS.Check(Ed25519JWK(RFC8037_X[..^2]))),                                          Is.EqualTo("badPublicKey"), "fewer than 32 bytes");
                Assert.That(TypeOf(() => ACMEJWS.Check(Ed25519JWK(Base64Url.EncodeToString(noPoint)))),                        Is.EqualTo("badPublicKey"), "no point");
                Assert.That(TypeOf(() => ACMEJWS.Check(new JObject(new JProperty("kty", "OKP"), new JProperty("crv", "Ed25519")))), Is.EqualTo("badPublicKey"), "no x");
            });

        }

        #endregion

    }

}
