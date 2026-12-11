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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.ACME.Server;

#endregion

namespace cloud.charging.open.PKI.Enrollment
{

    /// <summary>
    /// What the ACME server of the PKI - Hermod's <see cref="ACMEServer"/>, at
    /// "/acme/directory" - signs, for whom and for which names: the "acme" of
    /// the "pki" section of the configuration file, read as Hermod's
    /// <see cref="ACMEServerSettings"/> in the PKI's words for a profile
    /// (<see cref="PKIACMEIssuer"/>).
    /// </summary>
    public static class ACMESettings
    {

        /// <summary>
        /// For how many days a certificate is signed where a profile does not say.
        /// </summary>
        public const Int32 DefaultValidDays = ACMEServerSettings.DefaultValidDays;

        /// <summary>
        /// What is said where ACME signs for every name proven, to everybody.
        /// </summary>
        public const String OpenToEverybodyWarning = ACMEServerSettings.OpenToEverybodyWarning;

        /// <summary>
        /// Settings by which nothing is signed.
        /// </summary>
        public static ACMEServerSettings None
            => ACMEServerSettings.None;

        /// <summary>
        /// The settings from the "acme" of the "pki" section - none, where it
        /// says nothing - or why they are none.
        /// </summary>
        public static Boolean TryParse(JToken?                                        JSON,
                                       [NotNullWhen(true)]  out ACMEServerSettings?   Settings,
                                       [NotNullWhen(false)] out String?               Error)

            => ACMEServerSettings.TryParse(JSON, out Settings, out Error, PKIACMEIssuer.Words);

    }

}
