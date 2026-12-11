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
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.ACME.Server;

using cloud.charging.open.protocols.WWCP.Node.Web;

using cloud.charging.open.PKI.Enrollment;
using cloud.charging.open.PKI.Issuance;
using cloud.charging.open.PKI.Revocation;

#endregion

namespace cloud.charging.open.PKI
{

    /// <summary>
    /// The Automatic Certificate Management Environment, RFC 8555: the
    /// certificate of a server - of a CSMS, a gateway, a time server, a web
    /// interface - signed for whoever proves that the names are theirs, and
    /// renewed by its ACME client without anybody there, at "/acme" of the
    /// PKI's HTTP server; and below "v1/pki/acme" of the JSON API, what it
    /// signs and for whom.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The server is Hermod's (<see cref="ACMEServer"/>), signing with the
    /// CAs of this PKI (<see cref="PKIACMEIssuer"/>) as the "acme" of the
    /// "pki" section of the configuration file says
    /// (<see cref="Enrollment.ACMESettings"/>).
    /// </para>
    /// <para>
    /// | | |
    /// |---|---|
    /// | <c>GET /api/v1/pki/acme</c> | what ACME signs, where it is, how many accounts it has |
    /// | <c>PUT /api/v1/pki/acme</c> | what it signs from now on - kept in the configuration file |
    /// | <c>GET /api/v1/pki/acme/accounts</c> | its accounts |
    /// | <c>DELETE /api/v1/pki/acme/accounts/{id}</c> | an account deactivated |
    /// | <c>GET, POST /api/v1/pki/acme/eab</c> | the keys of external account bindings, and a new one |
    /// | <c>DELETE /api/v1/pki/acme/eab/{kid}</c> | a key not used yet, taken away |
    /// </para>
    /// </remarks>
    public partial class PKIHTTPAPI
    {

        #region Data

        /// <summary>
        /// Where the ACME server is, below the root of the HTTP server.
        /// </summary>
        public const String ACMEPath = ACMEServer.DefaultPath;

        #endregion

        #region (private) RegisterACMEURLTemplates()

        private void RegisterACMEURLTemplates()
        {

            AddHandler(HTTPPath.Root + "v1/pki/acme",                 GetACME,               HTTPMethod.GET);
            AddHandler(HTTPPath.Root + "v1/pki/acme",                 PutACME,               HTTPMethod.PUT);
            AddHandler(HTTPPath.Root + "v1/pki/acme/accounts",        GetACMEAccounts,       HTTPMethod.GET);
            AddHandler(HTTPPath.Root + "v1/pki/acme/accounts/{id}",   DeleteACMEAccount,     HTTPMethod.DELETE);
            AddHandler(HTTPPath.Root + "v1/pki/acme/eab",             GetACMEKeys,           HTTPMethod.GET);
            AddHandler(HTTPPath.Root + "v1/pki/acme/eab",             PostACMEKey,           HTTPMethod.POST);
            AddHandler(HTTPPath.Root + "v1/pki/acme/eab/{kid}",       DeleteACMEKey,         HTTPMethod.DELETE);

            try
            {
                PKI.ACMEServer.AttachTo(PKI.HTTPServer);
            }
            catch (ArgumentException e)
            {
                Log.Warning($"PKI: ACME could not be served at '{ACMEPath}': {e.Message}", "pki", "acme");
            }

        }

        private static String ContactsOf(ACMEAccount Account)

            => Account.Contacts.Count == 0
                   ? ""
                   : $" ({String.Join(", ", Account.Contacts.Select(contact => contact.Replace("mailto:", "", StringComparison.OrdinalIgnoreCase)))})";

        private static String IdOfACME(HTTPRequest Request)

            => Request.ParsedURLParameters.Length > 0
                   ? Request.ParsedURLParameters[0]
                   : "";

        #endregion


        #region (private) The JSON API: GetACME(Request) / PutACME(Request)

        /// <summary>
        /// GET /api/v1/pki/acme: what ACME signs, where it is, and how many
        /// accounts it has.
        /// </summary>
        private Task<HTTPResponse> GetACME(HTTPRequest Request)
        {

            if (!TryMayRead(Request, false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, ACMEJSON()));

        }

        /// <summary>
        /// PUT /api/v1/pki/acme: what ACME signs - {"issuer", "profile",
        /// "validDays", "profiles", "externalAccountRequired", "allowedNames",
        /// "challenges", "http01Port", "termsOfService"} - kept in the "pki"
        /// section of the configuration file; answered as GET is.
        /// </summary>
        /// <remarks>
        /// At the permission to make CAs: it has a CA sign without anybody
        /// there, for whoever proves a name.
        /// </remarks>
        private Task<HTTPResponse> PutACME(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(PKIAccess.Authorities), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!TryParseJSONObject(Request, out var json, out var errorResponse))
                return Task.FromResult(errorResponse);

            if (!ACMESettings.TryParse(json, out var settings, out var error) ||
                !PKI.TrySetACME(settings, out error))
            {
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, error));
            }

            Log.Notice(settings.Enabled
                           ? $"'{user.Id}' set what ACME signs: {DescribeACME(settings)}."
                           : $"'{user.Id}' set ACME to sign nothing.",
                       "pki", "acme", "configuration", "web");

            if (settings.OpenToEverybody)
                Log.Warning($"PKI: {ACMESettings.OpenToEverybodyWarning}", "pki", "acme", "security");

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, ACMEJSON()));

        }

        private JObject ACMEJSON()
        {

            var settings  = PKI.ACME;
            var json      = settings.ToJSON();
            var cas       = new JArray();

            foreach (var issuerId in new[] { settings.Default?.Issuer }.Concat(settings.Profiles.Values.Select(profile => profile.Issuer)).OfType<String>().Distinct())
            {
                var ca = PKI.Store.Get(issuerId);
                cas.Add(new JObject(
                            new JProperty("id",            issuerId),
                            new JProperty("commonName",    ca?.CommonName),
                            new JProperty("problem",       ProblemOf(issuerId, "ACME"))
                        ));
            }

            var accounts = PKI.ACMEState.Accounts();

            json.Add(new JProperty("enabled",              settings.Enabled));
            json.Add(new JProperty("path",                 ACMEPath + "/directory"));
            json.Add(new JProperty("https",                PKI.HTTPS));
            json.Add(new JProperty("issuers",              cas));
            json.Add(new JProperty("accounts",             accounts.Count(account => account.Status == "valid")));
            json.Add(new JProperty("externalAccountKeys",  PKI.ACMEState.ExternalAccountKeys().Count(key => key.BoundTo is null)));
            json.Add(new JProperty("problem",              PKI.ACMEState.LoadError));
            json.Add(new JProperty("warning",              settings.OpenToEverybody ? ACMESettings.OpenToEverybodyWarning : null));

            return json;

        }

        private String DescribeACME(ACMEServerSettings Settings)

            => String.Join("; ", new[] { (Name: (String?) null, Profile: Settings.Default) }.
                                     Concat(Settings.Profiles.Select(profile => (Name: (String?) profile.Key, Profile: (ACMEServerProfile?) profile.Value))).
                                     Where (one => one.Profile is not null).
                                     Select(one => $"{(one.Name is null ? "by default" : $"as '{one.Name}'")} a {PKI.ACMEServer.Issuer.InWords(one.Profile!)} of {one.Profile!.ValidDays} days below '{PKI.Store.Get(one.Profile.Issuer)?.CommonName ?? one.Profile.Issuer}'")) +
               (Settings.AllowedNames.Count == 0 ? ", for every name proven" : $", for {String.Join(", ", Settings.AllowedNames)}") +
               (Settings.ExternalAccountRequired ? ", to accounts opened with a key of the PKI" : "");

        #endregion

        #region (private) The JSON API: GetACMEAccounts(Request) / DeleteACMEAccount(Request)

        /// <summary>
        /// GET /api/v1/pki/acme/accounts: every account, with how many
        /// certificates it was signed.
        /// </summary>
        private Task<HTTPResponse> GetACMEAccounts(HTTPRequest Request)
        {

            if (!TryMayRead(Request, false, out _, out var refused))
                return Task.FromResult(refused);

            var array = new JArray(PKI.ACMEState.Accounts().Select(account => new JObject(
                                       new JProperty("id",               account.Id),
                                       new JProperty("status",           account.Status),
                                       new JProperty("contact",          new JArray(account.Contacts)),
                                       new JProperty("thumbprint",       account.Thumbprint),
                                       new JProperty("keyType",          account.JWK.Value<String>("kty") switch {
                                                                             "EC"  => $"EC {account.JWK.Value<String>("crv")}",
                                                                             "OKP" => account.JWK.Value<String>("crv"),
                                                                             _     => "RSA"
                                                                         }),
                                       new JProperty("createdAt",        account.CreatedAt.ToString("o")),
                                       new JProperty("externalAccount",  account.ExternalAccount),
                                       new JProperty("vouchedForBy",     account.VouchedForBy),
                                       new JProperty("certificates",     PKI.ACMEState.IssuedFor(account.Id).Count)
                                   )));

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, array));

        }

        /// <summary>
        /// DELETE /api/v1/pki/acme/accounts/{id}: an account deactivated for
        /// good (RFC 8555, section 7.3.6) - its key signs nothing any more.
        /// What it was signed stays as it is: revoking is another thing.
        /// </summary>
        private Task<HTTPResponse> DeleteACMEAccount(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(PKIAccess.Authorities), true, out var user, out var refused))
                return Task.FromResult(refused);

            var account = PKI.ACMEState.Account(IdOfACME(Request));

            if (account is null)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.NotFound, $"There is no account '{IdOfACME(Request)}' of ACME."));

            if (account.Status != "valid")
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.Conflict, $"The account '{account.Id}' of ACME is {account.Status} already."));

            if (!PKI.ACMEState.TryDeactivate(account, out var error))
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.InternalServerError, error));

            Log.Notice($"'{user.Id}' deactivated the account '{account.Id}' of ACME{ContactsOf(account)}.", "pki", "acme", "security");

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK, new JObject(new JProperty("id", account.Id), new JProperty("status", account.Status))));

        }

        #endregion

        #region (private) The JSON API: GetACMEKeys(Request) / PostACMEKey(Request) / DeleteACMEKey(Request)

        /// <summary>
        /// GET /api/v1/pki/acme/eab: the keys of external account bindings,
        /// without their MAC keys - which only the one who made a key ever sees.
        /// </summary>
        private Task<HTTPResponse> GetACMEKeys(HTTPRequest Request)
        {

            if (!TryMayRead(Request, false, out _, out var refused))
                return Task.FromResult(refused);

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.OK,
                                                new JArray(PKI.ACMEState.ExternalAccountKeys().Select(key => key.ToJSON()))));

        }

        /// <summary>
        /// POST /api/v1/pki/acme/eab: a new key of an external account binding
        /// - {"description"} - for one ACME client to open its account with,
        /// answered 201 with its "kid" and its "hmacKey", base64url, as certbot's
        /// --eab-kid and --eab-hmac-key take them. The MAC key is said this once.
        /// </summary>
        /// <remarks>
        /// At the permission to sign certificates of servers and clients: an
        /// account opened with the key is one this account vouches for.
        /// </remarks>
        private Task<HTTPResponse> PostACMEKey(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(PKIAccess.Issuance), true, out var user, out var refused))
                return Task.FromResult(refused);

            JObject json = [];

            if ((Request.HTTPBody?.Length ?? 0) > 0)
            {
                if (!TryParseJSONObject(Request, out var parsed, out var errorResponse))
                    return Task.FromResult(errorResponse);
                json = parsed;
            }

            var description = json["description"];

            if (description is not null && description.Type is not JTokenType.String and not JTokenType.Null)
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.BadRequest, "'description' is text."));

            if (!PKI.ACMEState.TryNewExternalAccountKey(description?.Type == JTokenType.String ? description.Value<String>() : null,
                                                        user.Id.ToString(), out var key, out var error))
            {
                return Task.FromResult(ErrorJSON(Request, HTTPStatusCode.InternalServerError, error));
            }

            Log.Notice($"'{user.Id}' made the key '{key.KeyId}' of an external account binding of ACME{(key.Description is null ? "" : $" ({key.Description})")}.",
                       "pki", "acme", "security");

            var answer = key.ToJSON();
            answer.Add(new JProperty("hmacKey",    Base64Url.EncodeToString(key.MACKey)));
            answer.Add(new JProperty("directory",  PKI.ACMEDirectoryAt()));

            return Task.FromResult(JSONResponse(Request, HTTPStatusCode.Created, answer));

        }

        /// <summary>
        /// DELETE /api/v1/pki/acme/eab/{kid}: a key of an external account
        /// binding taken away. An account it opened stays.
        /// </summary>
        private Task<HTTPResponse> DeleteACMEKey(HTTPRequest Request)
        {

            if (!TryAuthorize(Request, Permission.Edit(PKIAccess.Issuance), true, out var user, out var refused))
                return Task.FromResult(refused);

            if (!PKI.ACMEState.TryRemoveExternalAccountKey(IdOfACME(Request), out var notFound, out var error))
                return Task.FromResult(ErrorJSON(Request, notFound ? HTTPStatusCode.NotFound : HTTPStatusCode.InternalServerError, error));

            Log.Notice($"'{user.Id}' took away the key '{IdOfACME(Request)}' of an external account binding of ACME.", "pki", "acme", "security");

            return Task.FromResult(new HTTPResponse.Builder(Request) {
                                       HTTPStatusCode  = HTTPStatusCode.NoContent,
                                       CacheControl    = "no-store"
                                   }.WithCommonSecurityHeaders().AsImmutable);

        }

        #endregion

    }

}
