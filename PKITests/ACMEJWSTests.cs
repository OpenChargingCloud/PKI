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

using cloud.charging.open.PKI.Enrollment;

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

    }

}
