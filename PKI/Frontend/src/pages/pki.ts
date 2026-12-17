import { api,
         apiURL,
         type CertificateProfile,
         type PKICertificate,
         type PKICertificateDetails,
         type PKICertificates,
         type RevocationReason }  from '../api/client';
import { auth } from '../auth';
import { must } from '@node/html';
import type { Page } from '@node/router';
import { mayButNot, reloadButton, shell } from '@node/shell';
import { rememberTab, tabFromURL, tabsView, type Tab } from '@node/tabs';
import { copyText, errorMessage, field, isChecked, numberField, whileSaving } from '@node/ui';
import { anyFormTypedSinceDrawn, unsaved } from '@node/unsaved';
import { html, nothing, render, repeat, type TemplateResult } from '@node/view';

import { createACMETab }         from './pki/acme';
import { createESTTab }          from './pki/est';
import { createIssuanceForms }   from './pki/forms';
import { day,
         download,
         downloadBase64,
         fileName,
         formActions,
         inPairs,
         issuerPasswordOf,
         keyName,
         kindOf,
         moment,
         newPasswordFields,
         newPasswordOf,
         profileWords,
         reasonWords,
         v2gVersionLabel }       from './pki/helpers';
import { createRevocationTab }   from './pki/revocation';
import { createTransparencyTab } from './pki/transparency';

/**
 * The PKI: every certificate it made, filtered by its common name, with the
 * details of one at a time - and the forms that make more of them: a root CA,
 * a sub-CA below a CA, a certificate for a server or a client with a key made
 * here, and one for the key of a certificate signing request.
 *
 * One page in tabs rather than five pages, because the list is what every
 * form ends in: whatever is made is opened in it at once, and what is typed
 * into one form is still there after a look at the list. Each form is a draft
 * the page holds until it is sent; the filter is none.
 *
 * Beside them, the transparency log: every certificate the PKI signed, in the
 * order it signed them - a deleted one too - with the address a monitor reads
 * it at, and what the log signed last.
 *
 * And what the PKI revoked: a certificate is revoked in its details, and goes
 * into the CRL of its CA and is "revoked" when its responder is asked; the
 * Revocation tab says where certificates find them, and how each CA's CRL and
 * responder stand. A server's or a client's certificate goes out with its key
 * as a PKCS#12 file too.
 *
 * The EST tab says what the EST server of RFC 7030 signs - a CSR a charging
 * station sends, signed without anybody here - below which CA and as what,
 * without a label and at each label; and whether it makes the key of a station
 * that cannot make its own.
 *
 * The ACME tab says what the ACME server of RFC 8555 signs - the certificate
 * of a server whose client proves its names by http-01 or dns-01, and renews
 * it without anybody here - by default and as each profile, for which names;
 * the keys of external account bindings a client opens its account with, one
 * made here and said once; and the accounts, one deactivated for good.
 *
 * A root CA may be one of ISO 15118-2, Plug & Charge: a V2G, MO or OEM root.
 * Below it the forms make certificates of ISO 15118 only - the domain of a
 * sub-CA chosen, that of a SECC, contract, OEM provisioning or CPS certificate
 * following from its CA - each with the key and the extensions ISO 15118-2
 * has, and nothing else. A server's or a client's certificate otherwise
 * carries the signed certificate timestamp of the transparency log in itself.
 *
 * A key made here may be given a password, and need not. A CA whose key has
 * one signs only where its password is given again, so a form shows the field
 * for it once such a CA is chosen to sign; the details of a certificate give
 * its key a password, change it or take it away. The PKI keeps none of them.
 */

export const pkiPage: Page = {

    title: 'PKI',

    render({ root, url }) {

        const content = shell(root, {
            active:    '/pki',
            title:     'PKI',
            subtitle:  'The certificate authorities of this PKI, and every certificate they signed.',
            // Asked about first, where a form holds a draft: once it is
            // answered, the forms are what the PKI says again - empty.
            actions:   reloadButton(() => { content.querySelectorAll('form').forEach(form => form.reset()); return load(); })
        });

        render(content, html`<div class="loading">Loading ...</div>`);

        const mayMakeCAs  = auth.can('authorities', 'edit');
        const maySign     = auth.can('issuance',    'edit');

        const allTabs: Tab[] = [
            { id: 'certificates',  label: 'Certificates',     icon: 'fa-list'           },
            { id: 'root-ca',       label: 'New root CA',      icon: 'fa-crown'          },
            { id: 'sub-ca',        label: 'New sub-CA',       icon: 'fa-sitemap'        },
            { id: 'issue',         label: 'New certificate',  icon: 'fa-file-signature' },
            { id: 'csr',           label: 'Sign a CSR',       icon: 'fa-file-import'    },
            { id: 'transparency',  label: 'Transparency log', icon: 'fa-scroll'         },
            { id: 'revocation',    label: 'Revocation',       icon: 'fa-ban'            },
            { id: 'est',           label: 'EST',              icon: 'fa-robot'          },
            { id: 'acme',          label: 'ACME',             icon: 'fa-arrows-rotate'  }
        ];

        const tabs = allTabs.filter(tab => tab.id === 'certificates' || tab.id === 'transparency' || tab.id === 'revocation' || tab.id === 'est' || tab.id === 'acme'
                                        || ((tab.id === 'root-ca' || tab.id === 'sub-ca') && mayMakeCAs)
                                        ||  (tab.id === 'issue'                          && maySign)
                                        ||  (tab.id === 'csr'                            && (maySign || mayMakeCAs)));

        let cancelled = false;

        /** What the PKI last said. */
        let current:        PKICertificates | null        = null;

        /** The tab shown. */
        let shown = tabFromURL(tabs, url);

        /** What the list is narrowed to: a text in the common name, and a profile. */
        let narrow          = '';
        let narrowProfile:  CertificateProfile | ''        = '';

        /** The certificate whose details are open, and what the PKI said of it. */
        let openId:         string | null                  = null;
        let details:        PKICertificateDetails | null   = null;
        let detailsProblem                                 = '';

        /** What the last form made, said above the list it was opened in. */
        let made                                           = '';

        const isCancelled = (): boolean => cancelled;

        function openFromOtherTab(id: string): void {
            show('certificates');
            void open(id);
        }

        const forms = createIssuanceForms({
            content,
            mayMakeCAs,
            maySign,
            isCancelled,
            draw,
            showTab:            show,
            commonNameOf,
            minPasswordLength:  () => current?.minKeyPasswordLength ?? 8,
            make
        });

        const transparency = createTransparencyTab({
            content,
            isCancelled,
            draw,
            openCertificate: openFromOtherTab
        });

        const revocation = createRevocationTab({
            content,
            mayMakeCAs,
            isCancelled,
            draw,
            openCertificate: openFromOtherTab
        });

        const est = createESTTab({
            content,
            mayMakeCAs,
            isCancelled,
            draw,
            getCurrent: () => current
        });

        const acme = createACMETab({
            content,
            mayMakeCAs,
            maySign,
            isCancelled,
            draw
        });


        /** Show another tab, and keep it in the address - and read the log, where it is the log's. */
        function show(id: string): void {
            shown = id;
            rememberTab(tabs, id);
            draw();
            if (id === 'transparency')
                void transparency.load();
            if (id === 'revocation')
                void revocation.load();
            if (id === 'est')
                void est.load();
            if (id === 'acme')
                void acme.load();
        }

        /** Every certificate, or those the filter lets through. */
        function listed(all: PKICertificate[]): PKICertificate[] {
            const text = narrow.trim().toLowerCase();
            return all.filter(certificate => (text.length === 0 || certificate.commonName.toLowerCase().includes(text)) &&
                                             (narrowProfile === '' || certificate.profile === narrowProfile));
        }

        function commonNameOf(Id: string | null): string {
            return current?.certificates.find(certificate => certificate.id === Id)?.commonName ?? '';
        }


        /** The whole page, from what the PKI last said. */
        function draw(): void {

            if (current === null)
                return;

            const pki = current;

            render(content, html`

                ${mayMakeCAs || maySign ? nothing : html`
                    <div class="notice">
                        ${mayButNot('look at the certificates of this PKI', 'sign any')}
                    </div>
                `}

                ${tabsView(tabs, shown, show, 'PKI')}

                <section class="tab-panel" role="tabpanel" id="panel-certificates" aria-labelledby="tab-certificates" ?hidden=${shown !== 'certificates'}>
                    ${listView(pki)}
                    ${openId !== null ? detailsView() : nothing}
                </section>

                ${mayMakeCAs ? html`
                    <section class="tab-panel" role="tabpanel" id="panel-root-ca" aria-labelledby="tab-root-ca" ?hidden=${shown !== 'root-ca'}>
                        ${forms.rootCAView(pki)}
                    </section>
                    <section class="tab-panel" role="tabpanel" id="panel-sub-ca" aria-labelledby="tab-sub-ca" ?hidden=${shown !== 'sub-ca'}>
                        ${forms.subCAView(pki)}
                    </section>` : nothing}

                ${maySign ? html`
                    <section class="tab-panel" role="tabpanel" id="panel-issue" aria-labelledby="tab-issue" ?hidden=${shown !== 'issue'}>
                        ${forms.issueView(pki)}
                    </section>` : nothing}

                ${maySign || mayMakeCAs ? html`
                    <section class="tab-panel" role="tabpanel" id="panel-csr" aria-labelledby="tab-csr" ?hidden=${shown !== 'csr'}>
                        ${forms.csrView(pki)}
                    </section>` : nothing}

                <section class="tab-panel" role="tabpanel" id="panel-transparency" aria-labelledby="tab-transparency" ?hidden=${shown !== 'transparency'}>
                    ${transparency.view()}
                </section>

                <section class="tab-panel" role="tabpanel" id="panel-revocation" aria-labelledby="tab-revocation" ?hidden=${shown !== 'revocation'}>
                    ${revocation.view()}
                </section>

                <section class="tab-panel" role="tabpanel" id="panel-est" aria-labelledby="tab-est" ?hidden=${shown !== 'est'}>
                    ${est.view(pki)}
                </section>

                <section class="tab-panel" role="tabpanel" id="panel-acme" aria-labelledby="tab-acme" ?hidden=${shown !== 'acme'}>
                    ${acme.view(pki)}
                </section>

            `);

        }


        // ------------------------------------------------------------------
        // The list
        // ------------------------------------------------------------------

        function listView(pki: PKICertificates): TemplateResult {

            const shownNow = listed(pki.certificates);

            return html`
                <section class="card" id="pki-certificates">

                    <h2><i class="fa-solid fa-certificate"></i> Certificates</h2>

                    ${made.length > 0 ? html`<div class="notice" id="pki-made" role="status">${made}</div>` : nothing}

                    <div class="pki-filter">
                        <input type="search" id="pki-narrow" placeholder="Common name contains ..." aria-label="Common name contains"
                               .value=${narrow} @input=${(event: Event) => { narrow = (event.currentTarget as HTMLInputElement).value; draw(); }} />
                        <select id="pki-profile" aria-label="Profile"
                                @change=${(event: Event) => { narrowProfile = (event.currentTarget as HTMLSelectElement).value as CertificateProfile | ''; draw(); }}>
                            <option value="" ?selected=${narrowProfile === ''}>Every profile</option>
                            ${(Object.keys(profileWords) as CertificateProfile[]).map(profile => html`
                                <option value="${profile}" ?selected=${narrowProfile === profile}>${profileWords[profile]}</option>
                            `)}
                        </select>
                        <span class="muted" id="pki-count">${shownNow.length} of ${pki.total}</span>
                    </div>

                    ${pki.total === 0
                          ? html`<p class="hint">
                                     This PKI has no certificate yet.
                                     ${mayMakeCAs ? html`Everything begins with a <button type="button" class="btn small" @click=${() => show('root-ca')}>root CA</button>.` : nothing}
                                 </p>`
                          : shownNow.length === 0
                                ? html`<p class="hint">No certificate is let through by the filter.</p>`
                                : html`
                                    <div class="table-scroll">
                                      <table class="records pki-list">
                                          <thead><tr><th>Profile</th><th>Common name</th><th>Signed by</th><th>Valid until</th><th>Status</th><th>Key</th></tr></thead>
                                          <tbody>
                                              ${repeat(shownNow, certificate => certificate.id, certificate => html`
                                                  <tr data-id="${certificate.id}" class="${certificate.id === openId ? 'open' : ''}"
                                                      @click=${() => void open(certificate.id === openId ? null : certificate.id)}>
                                                      <td><span class="chip ${certificate.v2g ? 'on' : ''}" title="${certificate.v2g ? v2gVersionLabel(certificate.v2gVersion) : ''}">${kindOf(certificate)}</span></td>
                                                      <td class="common-name">${certificate.commonName}</td>
                                                      <td>${certificate.issuerId === null ? html`<span class="muted">itself</span>` : commonNameOf(certificate.issuerId) || html`<span class="muted">${certificate.issuer}</span>`}</td>
                                                      <td>${day(certificate.notAfter)}</td>
                                                      <td>${statusChip(certificate)}</td>
                                                      <td>${certificate.hasPrivateKey
                                                                ? certificate.keyEncrypted
                                                                      ? html`<i class="fa-solid fa-lock" title="Its private key is in this PKI, with a password"></i>`
                                                                      : html`<i class="fa-solid fa-key" title="Its private key is in this PKI, without a password"></i>`
                                                                : certificate.fromCSR ? html`<span class="muted">CSR</span>` : nothing}</td>
                                                  </tr>
                                              `)}
                                          </tbody>
                                      </table>
                                    </div>
                                `}

                    <p class="hint">Kept below <code>${pki.directory}</code>, one file per certificate and one per key, named by its fingerprint.</p>

                </section>
            `;

        }

        function statusChip(Certificate: PKICertificate): TemplateResult {
            return Certificate.status === 'valid'
                       ? html`<span class="chip ok">valid</span>`
                       : Certificate.status === 'revoked'
                             ? html`<span class="chip bad">revoked</span>`
                             : html`<span class="chip warn">${Certificate.status === 'expired' ? 'expired' : 'not yet valid'}</span>`;
        }


        // ------------------------------------------------------------------
        // The details of one
        // ------------------------------------------------------------------

        function detailsView(): TemplateResult {

            if (detailsProblem.length > 0)
                return html`<div class="error-box">${detailsProblem}</div>`;

            if (details === null)
                return html`<div class="loading">Loading ...</div>`;

            const certificate  = details;
            const isCA         = certificate.profile === 'rootCA' || certificate.profile === 'subCA';
            const mayDelete    = isCA ? mayMakeCAs : maySign;

            return html`
                <section class="card pki-details" id="pki-details">

                    <h2><i class="fa-solid ${isCA ? 'fa-sitemap' : 'fa-file-contract'}"></i> ${certificate.commonName}</h2>

                    <div class="kv"><span class="k">Profile</span><span class="v" id="pki-details-profile">${kindOf(certificate)}${certificate.fromCSR ? ', signed for a CSR' : ''}
                        ${certificate.v2g ? html`<span class="chip on">${v2gVersionLabel(certificate.v2gVersion)}, domain ${certificate.v2g}</span>` : nothing}</span></div>
                    <div class="kv"><span class="k">Subject</span><span class="v"><code>${certificate.subject}</code></span></div>
                    <div class="kv"><span class="k">Chain</span><span class="v">
                        ${certificate.chain.map((step, at) => html`${at > 0 ? html`<i class="fa-solid fa-arrow-left chain-step muted"></i>` : nothing}<button type="button" class="btn small chain-step" ?disabled=${step.id === certificate.id} @click=${() => void open(step.id)}>${step.commonName}</button>`)}
                    </span></div>
                    <div class="kv"><span class="k">Valid</span><span class="v">from ${moment(certificate.notBefore)} until ${moment(certificate.notAfter)} ${statusChip(certificate)}</span></div>
                    <div class="kv"><span class="k">Key</span><span class="v">${keyName(certificate.keyAlgorithm)}${certificate.hasPrivateKey
                                                                                                                  ? certificate.keyEncrypted
                                                                                                                        ? ', its private key in this PKI, with a password'
                                                                                                                        : ', its private key in this PKI, without a password'
                                                                                                                  : ''}</span></div>
                    ${certificate.subjectAlternativeNames.length > 0 ? html`
                        <div class="kv"><span class="k">Other names</span><span class="v">${certificate.subjectAlternativeNames.map(name => html`<code>${name}</code> `)}</span></div>` : nothing}
                    ${isCA ? html`
                        <div class="kv"><span class="k">Path length</span><span class="v">${certificate.pathLength ?? html`<span class="muted">none - any number of sub-CAs below it</span>`}</span></div>
                        <div class="kv"><span class="k">Signed</span><span class="v">${certificate.issuedCount} certificate(s), ${certificate.belowCount} below it in all</span></div>` : nothing}
                    <div class="kv"><span class="k">Serial number</span><span class="v"><code>${certificate.serialNumber}</code></span></div>
                    <div class="kv"><span class="k">SHA-256</span><span class="v fingerprint">${inPairs(certificate.id)}</span></div>
                    <div class="kv"><span class="k">Transparency log</span><span class="v" id="pki-details-log">${certificate.transparency
                        ? html`entry #${certificate.transparency.index}, since ${moment(certificate.transparency.loggedAt)}${certificate.transparency.embedded
                                  ? html` - <span class="chip ok">its timestamp in the certificate</span>` : nothing}`
                        : html`<span class="muted">not in it</span>`}</span></div>
                    <div class="kv"><span class="k">Made</span><span class="v">${moment(certificate.createdAt)}${certificate.createdBy !== null ? ` by ${certificate.createdBy}` : ''}</span></div>
                    ${certificate.revocation ? html`
                        <div class="kv"><span class="k">Revoked</span><span class="v" id="pki-details-revoked">
                            ${moment(certificate.revocation.revokedAt)}${certificate.revocation.revokedBy !== null ? ` by ${certificate.revocation.revokedBy}` : ''}:
                            ${reasonWords[certificate.revocation.reason]}
                        </span></div>` : nothing}
                    ${certificate.revocationServices ? caRevocationRows(certificate.revocationServices) : nothing}

                    <div class="pki-actions">
                        <button type="button" class="btn small" id="pki-copy" @click=${(event: Event) => void copy(event.currentTarget as HTMLButtonElement, certificate.pem)}>
                            <i class="fa-solid fa-copy"></i> Copy PEM
                        </button>
                        <button type="button" class="btn small" id="pki-download" @click=${() => download(fileName(certificate, '.crt.pem'), certificate.pem)}>
                            <i class="fa-solid fa-download"></i> Certificate
                        </button>
                        ${certificate.chain.length > 1 ? html`
                            <button type="button" class="btn small" id="pki-download-chain" @click=${() => download(fileName(certificate, '.chain.pem'), certificate.chainPem)}>
                                <i class="fa-solid fa-link"></i> Chain without the root
                            </button>` : nothing}
                        ${certificate.mayDownloadPrivateKey ? html`
                            <button type="button" class="btn small" id="pki-download-key" @click=${() => void downloadKey(certificate)}>
                                <i class="fa-solid fa-key"></i> Private key
                            </button>` : nothing}
                        ${certificate.revocationServices?.crl ? html`
                            <a class="btn small" id="pki-download-crl" href="${apiURL(`/pki/crl/${certificate.id}.crl`)}" download="${fileName(certificate, '.crl')}">
                                <i class="fa-solid fa-ban"></i> CRL
                            </a>` : nothing}
                        ${mayDelete ? html`
                            <button type="button" class="btn small danger" id="pki-delete" @click=${() => void remove(certificate)}>
                                <i class="fa-solid fa-trash"></i> Delete
                            </button>` : nothing}
                        <span class="form-notice" role="status" id="pki-details-note"></span>
                        <span class="form-error"  role="alert"  id="pki-details-error"></span>
                    </div>

                    <pre class="pem">${certificate.pem}</pre>

                    ${certificate.mayDownloadPrivateKey ? pkcs12View(certificate) : nothing}

                    ${certificate.hasPrivateKey && mayDelete ? keyPasswordView(certificate) : nothing}

                    ${certificate.revocationServices && certificate.hasPrivateKey && mayMakeCAs ? signCRLView(certificate) : nothing}

                    ${certificate.mayRevoke ? revokeView(certificate) : nothing}

                </section>
            `;

        }

        /** What a CA's CRL and responder say, in the rows of its details. */
        function caRevocationRows(Services: NonNullable<PKICertificateDetails['revocationServices']>): TemplateResult {
            return html`
                <div class="kv"><span class="k">CRL</span><span class="v" id="pki-details-crl">${Services.crl
                    ? html`number ${Services.crl.number}, ${Services.crl.entries} certificate(s) in it, signed ${moment(Services.crl.thisUpdate)}${Services.crl.nextUpdate !== null ? html`, until ${moment(Services.crl.nextUpdate)}` : nothing}
                           ${Services.automatic ? html`<span class="muted">- signed anew by the PKI by itself</span>` : nothing}`
                    : html`<span class="muted">none yet${Services.hasKey ? ' - signed the next time its key is open' : ': its key is not in this PKI'}</span>`}</span></div>
                <div class="kv"><span class="k">OCSP responder</span><span class="v" id="pki-details-responder">${Services.responder
                    ? html`until ${moment(Services.responder.notAfter)}`
                    : html`<span class="muted">none yet</span>`}</span></div>
            `;
        }

        /** The certificate, its key and the sub-CAs above it, as one PKCS#12 file. */
        function pkcs12View(Certificate: PKICertificateDetails): TemplateResult {
            return html`
                <form id="pkcs12-form" class="form-stack pkcs12" @submit=${(event: SubmitEvent) => onPKCS12(event, Certificate)}>

                    <h3><i class="fa-solid fa-file-zipper"></i> As PKCS#12</h3>

                    <p class="hint">
                        The certificate, its private key and the sub-CAs above it - not the root - in one file, as Windows,
                        Java and many a charging station import it. The file is encrypted with a password of its own.
                    </p>

                    ${Certificate.keyEncrypted ? html`
                        <label>Password of its key
                            <input type="password" name="keyPassword" required autocomplete="off" />
                        </label>` : nothing}

                    <label>Password of the file
                        <input type="password" name="pkcs12Password" required minlength="${current?.minKeyPasswordLength ?? 8}" autocomplete="new-password" />
                        <span class="hint">${current?.minKeyPasswordLength ?? 8} characters at least; whatever imports the file asks for it.</span>
                    </label>
                    <label>The password again
                        <input type="password" name="pkcs12PasswordAgain" required autocomplete="new-password" />
                    </label>
                    <label class="checkbox">
                        <input type="checkbox" name="legacy" />
                        Encrypted as older devices read it - Triple-DES and SHA-1, for nothing that opens AES
                    </label>

                    ${formActions('pkcs12', 'Download as PKCS#12')}

                </form>
            `;
        }

        async function onPKCS12(event: SubmitEvent, Certificate: PKICertificateDetails): Promise<void> {

            event.preventDefault();

            const form      = event.currentTarget as HTMLFormElement;
            const error     = must<HTMLElement>(content, '#pkcs12-error');
            const password  = field(form, 'pkcs12Password', false);

            error.textContent = '';

            if (password !== field(form, 'pkcs12PasswordAgain', false)) {
                error.textContent = 'The two passwords are not the same.';
                return;
            }

            const keyPassword  = Certificate.keyEncrypted ? field(form, 'keyPassword', false) : null;
            const legacy       = isChecked(form, 'legacy');

            try
            {
                const file = await whileSaving(content, must<HTMLElement>(content, '#pkcs12-note'),
                                               () => api.pki.pkcs12(Certificate.id, keyPassword, password, legacy));
                form.reset();
                downloadBase64(file.fileName, file.pkcs12, 'application/x-pkcs12');
                must<HTMLElement>(content, '#pkcs12-note').textContent = `Downloaded ${file.fileName}.`;
            }
            catch (problem)
            {
                error.textContent = errorMessage(problem);
            }

        }

        /** Revoke it, for good, and why. */
        function revokeView(Certificate: PKICertificateDetails): TemplateResult {

            const isCA = Certificate.profile === 'rootCA' || Certificate.profile === 'subCA';

            return html`
                <form id="revoke-form" class="form-stack revoke" @submit=${(event: SubmitEvent) => onRevoke(event, Certificate)}>

                    <h3><i class="fa-solid fa-ban"></i> Revoke</h3>

                    <p class="hint">
                        For good: it goes into the CRL of its CA, signed anew at once, and its CA's OCSP responder says "revoked"
                        to whoever asks - also after it is deleted from this PKI. A certificate to be believed again is made anew.
                    </p>

                    <label>Why
                        <select name="reason">
                            ${(Object.keys(reasonWords) as RevocationReason[]).filter(reason => isCA || reason !== 'caCompromise').map(reason => html`
                                <option value="${reason}">${reason} - ${reasonWords[reason]}</option>
                            `)}
                        </select>
                    </label>

                    ${Certificate.issuerKeyEncrypted ? html`
                        <label>Password of the key of its CA
                            <input type="password" name="issuerKeyPassword" required autocomplete="off" />
                            <span class="hint">The CRL of '${commonNameOf(Certificate.issuerId)}' is signed with its key, which has a password.</span>
                        </label>` : nothing}

                    <div class="form-actions">
                        <button type="submit" class="btn danger">Revoke it</button>
                        <span id="revoke-note"  class="form-notice" role="status"></span>
                        <span id="revoke-error" class="form-error"  role="alert"></span>
                    </div>

                </form>
            `;

        }

        function onRevoke(event: SubmitEvent, Certificate: PKICertificateDetails): void {

            event.preventDefault();

            const form    = event.currentTarget as HTMLFormElement;
            const reason  = field(form, 'reason') as RevocationReason;

            if (!confirm(`Revoke the ${profileWords[Certificate.profile]} '${Certificate.commonName}' for good?\n\nThis is not undone: a certificate to be believed again is made anew.`))
                return;

            const issuerKeyPassword = Certificate.issuerKeyEncrypted ? issuerPasswordOf(form) : null;

            void make(form, 'revoke', () => api.pki.revoke(Certificate.id, reason, issuerKeyPassword),
                      revoked => `Revoked the ${profileWords[revoked.profile]} '${revoked.commonName}': ${reasonWords[reason]}.` +
                                 ((revoked as { warning?: string | null }).warning ? ` ${(revoked as { warning?: string | null }).warning}` : ''));

        }

        /** Sign the CRL of a CA anew, by hand: what a CA whose key has a password needs. */
        function signCRLView(Certificate: PKICertificateDetails): TemplateResult {
            return html`
                <form id="sign-crl-form" class="form-stack sign-crl" @submit=${(event: SubmitEvent) => onSignCRL(event, Certificate)}>

                    <h3><i class="fa-solid fa-rotate"></i> Sign its CRL anew</h3>

                    <p class="hint">
                        ${Certificate.keyEncrypted
                              ? 'Its key has a password, so the PKI signs its CRL only where somebody gives it: now, or the next time it signs or revokes a certificate. Its OCSP responder is made anew too where that is due.'
                              : 'The PKI signs its CRL anew by itself, before half of its time is over; this signs it now, for as long as is asked.'}
                    </p>

                    ${Certificate.keyEncrypted ? html`
                        <label>Password of its key
                            <input type="password" name="keyPassword" required autocomplete="off" />
                        </label>` : nothing}

                    <label>Believed for (days)
                        <input type="number" name="validDays" min="1" max="365" placeholder="${Certificate.keyEncrypted ? (revocation.overview()?.crlValidDaysWithPassword ?? 30) : (revocation.overview()?.crlValidDays ?? 7)}" />
                        <span class="hint">Empty for what the PKI gives a CRL of a CA like this one.</span>
                    </label>

                    ${formActions('sign-crl', 'Sign the CRL')}

                </form>
            `;
        }

        async function onSignCRL(event: SubmitEvent, Certificate: PKICertificateDetails): Promise<void> {

            event.preventDefault();

            const form         = event.currentTarget as HTMLFormElement;
            const error        = must<HTMLElement>(content, '#sign-crl-error');
            const keyPassword  = Certificate.keyEncrypted ? field(form, 'keyPassword', false) : null;
            const validDays    = field(form, 'validDays') === '' ? null : numberField(form, 'validDays');

            error.textContent = '';

            try
            {
                const services = await whileSaving(content, must<HTMLElement>(content, '#sign-crl-note'),
                                                   () => api.pki.signCRL(Certificate.id, keyPassword, validDays));
                form.reset();
                if (details !== null && details.id === Certificate.id)
                    details = { ...details, revocationServices: services };
                draw();
                must<HTMLElement>(content, '#sign-crl-note').textContent = `Signed CRL number ${services.crl?.number ?? '?'}.`;
            }
            catch (problem)
            {
                error.textContent = errorMessage(problem);
            }

        }

        /** Give the key of a certificate a password, change it, or take it away. */
        function keyPasswordView(Certificate: PKICertificateDetails): TemplateResult {
            return html`
                <form id="key-password-form" class="form-stack key-password" @submit=${(event: SubmitEvent) => onKeyPassword(event, Certificate)}>

                    <h3><i class="fa-solid fa-lock"></i> Password of its private key</h3>

                    <p class="hint">
                        ${Certificate.keyEncrypted
                              ? 'Its key has a password. A new one replaces it; none takes it away, and the key is kept unencrypted.'
                              : 'Its key has no password: whoever can read the directory of this PKI can use it. A password is optional.'}
                    </p>

                    ${Certificate.keyEncrypted ? html`
                        <label>The password it has
                            <input type="password" name="password" required autocomplete="off" />
                        </label>` : nothing}

                    ${newPasswordFields(current?.minKeyPasswordLength ?? 8, Certificate.keyEncrypted ? 'Empty, to take the password away.' : '', Certificate.keyEncrypted ? 'The new password' : 'Password of its key')}

                    ${formActions('key-password', Certificate.keyEncrypted ? 'Change the password' : 'Give it a password')}

                </form>
            `;
        }

        function onKeyPassword(event: SubmitEvent, Certificate: PKICertificateDetails): void {

            event.preventDefault();

            const form         = event.currentTarget as HTMLFormElement;
            const newPassword  = newPasswordOf(content, form, 'key-password');

            if (newPassword === undefined)
                return;

            if (newPassword === null && !Certificate.keyEncrypted) {
                must<HTMLElement>(content, '#key-password-error').textContent = 'Its key has no password, and none was given.';
                return;
            }

            const password = Certificate.keyEncrypted ? field(form, 'password', false) : null;

            void make(form, 'key-password', () => api.pki.keyPassword(Certificate.id, password, newPassword),
                      changed => newPassword === null
                                     ? `The private key of '${changed.commonName}' has no password any more.`
                                     : Certificate.keyEncrypted
                                           ? `The private key of '${changed.commonName}' has a new password.`
                                           : `The private key of '${changed.commonName}' has a password now.`);

        }

        /** Open the details of a certificate - or close them, with null. */
        async function open(Id: string | null): Promise<void> {

            openId          = Id;
            details         = null;
            detailsProblem  = '';
            draw();

            if (Id === null)
                return;

            try
            {
                const loaded = await api.pki.get(Id);
                if (cancelled || openId !== Id)
                    return;
                details = loaded;
            }
            catch (problem)
            {
                if (cancelled || openId !== Id)
                    return;
                detailsProblem = `The certificate could not be loaded: ${errorMessage(problem)}`;
            }

            draw();

        }

        async function copy(Button: HTMLButtonElement, Text: string): Promise<void> {
            must<HTMLElement>(content, '#pki-details-note').textContent = await copyText(Text);
            Button.blur();
        }

        async function downloadKey(Certificate: PKICertificateDetails): Promise<void> {

            const error = must<HTMLElement>(content, '#pki-details-error');
            error.textContent = '';

            try
            {
                const key = await api.pki.privateKey(Certificate.id);
                download(fileName(Certificate, '.key.pem'), key.privateKey);
                if (key.encrypted)
                    must<HTMLElement>(content, '#pki-details-note').textContent = 'The key is encrypted with its password, which whatever opens it asks for.';
            }
            catch (problem)
            {
                error.textContent = errorMessage(problem);
            }

        }

        async function remove(Certificate: PKICertificateDetails): Promise<void> {

            const what   = `the ${profileWords[Certificate.profile]} '${Certificate.commonName}'`;
            const below  = Certificate.belowCount;

            const question = (below > 0
                                  ? `Delete ${what} and the ${below} certificate(s) below it for good?`
                                  : `Delete ${what} for good?`) +
                             '\n\nIts file and its key are gone afterwards. Nothing that went out is revoked by this: ' +
                             'whoever believes its root goes on believing it.';

            if (!confirm(question))
                return;

            const error = must<HTMLElement>(content, '#pki-details-error');
            error.textContent = '';

            try
            {

                const deleted = await whileSaving(content, must<HTMLElement>(content, '#pki-details-note'),
                                                  () => api.pki.remove(Certificate.id, below > 0));

                openId   = null;
                details  = null;
                made     = `Deleted ${what}${deleted.deleted.length > 1 ? ` and ${deleted.deleted.length - 1} certificate(s) below it` : ''}.` +
                           (deleted.warning ? ` ${deleted.warning}` : '');

                await load();

            }
            catch (problem)
            {
                error.textContent = errorMessage(problem);
            }

        }


        /**
         * Send what a form made, and open it in the list - or say why not
         * beside the form, which keeps what was typed.
         */
        async function make(Form:   HTMLFormElement,
                            Id:     string,
                            Doing:  () => Promise<PKICertificateDetails>,
                            Words:  (made: PKICertificateDetails) => string): Promise<void> {

            const error = must<HTMLElement>(content, `#${Id}-error`);
            error.textContent = '';

            try
            {

                const created = await whileSaving(content, must<HTMLElement>(content, `#${Id}-note`), Doing);

                Form.reset();

                forms.afterMade(Id);

                made            = Words(created);
                openId          = created.id;
                details         = created;
                detailsProblem  = '';
                narrow          = '';
                narrowProfile   = '';

                shown = 'certificates';
                rememberTab(tabs, shown);

                await load();

            }
            catch (problem)
            {
                error.textContent = errorMessage(problem);
            }

        }


        // ------------------------------------------------------------------
        // Loading
        // ------------------------------------------------------------------

        async function load(): Promise<void> {

            try
            {

                const loaded = await api.pki.list();

                if (cancelled)
                    return;

                current = loaded;

                // A certificate deleted somewhere else meanwhile has no
                // details to show any more.
                if (openId !== null && !loaded.certificates.some(certificate => certificate.id === openId)) {
                    openId   = null;
                    details  = null;
                }

                draw();

                if (shown === 'transparency')
                    void transparency.load();

                if (shown === 'revocation')
                    void revocation.load();

                if (shown === 'est')
                    void est.load();

                if (shown === 'acme')
                    void acme.load();

            }
            catch (problem)
            {
                if (!cancelled)
                    render(content, html`
                        <div class="error-box">The certificates of this PKI could not be loaded: ${errorMessage(problem)}</div>
                    `);
            }

        }

        const release = unsaved.heldBy(() => anyFormTypedSinceDrawn(content));

        void load();

        return () => { cancelled = true; forms.dispose(); release(); };

    }

};
