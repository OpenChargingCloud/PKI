import { api,
         type CSRInspection,
         type ISO15118Version,
         type PKICertificate,
         type PKICertificateDetails,
         type PKICertificates,
         type V2GDomain } from '../../api/client';
import { appendText, pemBox } from '@node/pemBox';
import { errorMessage, field, isChecked, numberField } from '@node/ui';
import { html, nothing, repeat, type TemplateResult } from '@node/view';

import { day,
         formActions,
         issuerPasswordOf,
         keyName,
         kindOf,
         leafDomainBelow,
         leafWords,
         namesIn,
         newPasswordFields,
         newPasswordOf,
         signers,
         subCADomainsBelow,
         subjectOf,
         v2gRoots,
         v2gVersionLabel } from './helpers';

export interface IssuanceFormsContext {
    content:       HTMLElement;
    mayMakeCAs:    boolean;
    maySign:       boolean;
    isCancelled:   () => boolean;
    draw:          () => void;
    showTab:       (id: string) => void;
    commonNameOf:  (id: string | null) => string;
    minPasswordLength: () => number;
    make:          (Form:  HTMLFormElement,
                    Id:    string,
                    Doing: () => Promise<PKICertificateDetails>,
                    Words: (made: PKICertificateDetails) => string) => Promise<void>;
}

export interface IssuanceForms {
    rootCAView:      (pki: PKICertificates) => TemplateResult;
    subCAView:       (pki: PKICertificates) => TemplateResult;
    issueView:       (pki: PKICertificates) => TemplateResult;
    csrView:         (pki: PKICertificates) => TemplateResult;
    afterMade:       (id: string) => void;
    dispose:         () => void;
}

/**
 * The four certificate-making tabs of the PKI page: New root CA, New sub-CA,
 * New certificate (server or client) and Sign a CSR.
 */
export function createIssuanceForms(Context: IssuanceFormsContext): IssuanceForms {

    /** The CA each form has chosen to sign, by the id of the form; its first where none was. */
    const issuerChosen: Record<string, string> = {};

    /** Whether the root CA of the form is one of ISO 15118, of which domain and which edition. */
    let rootV2G:         V2GDomain | ''               = '';
    let rootV2GVersion:  ISO15118Version              = '15118-2';

    /** What the CSR in its box says, once the PKI has been asked. */
    let csrPreview:  CSRInspection | null         = null;
    let csrProblem                                = '';
    let csrTimer:    ReturnType<typeof setTimeout> | undefined;

    function subjectFields(): TemplateResult {
        return html`
            <div class="subject-fields">
                <label>Common name (CN)
                    <input name="commonName" required maxlength="64" autocomplete="off" />
                </label>
                <label>Organization (O)
                    <input name="organization" maxlength="64" />
                </label>
                <label>Organizational unit (OU)
                    <input name="organizationalUnit" maxlength="64" />
                </label>
                <label>Country (C)
                    <input name="country" class="capitals" maxlength="2" pattern="[A-Za-z]{2}" placeholder="DE" />
                </label>
                <label>State or province (ST)
                    <input name="state" maxlength="64" />
                </label>
                <label>Locality (L)
                    <input name="locality" maxlength="64" />
                </label>
            </div>
        `;
    }

    function keyField(pki: PKICertificates, Preset: string): TemplateResult {
        return html`
            <label>Key
                <select name="keyAlgorithm">
                    ${pki.keyAlgorithms.map(algorithm => html`<option value="${algorithm}" ?selected=${algorithm === Preset}>${keyName(algorithm)}</option>`)}
                </select>
            </label>
        `;
    }

    function validityField(pki: PKICertificates, Days: number, Hint: string): TemplateResult {
        return html`
            <label>Valid for (days)
                <input type="number" name="validDays" min="1" max="${pki.maxValidityDays}" value="${Days}" required />
                <span class="hint">${Hint}</span>
            </label>
        `;
    }

    function pathLengthField(Preset: string, Hint: string): TemplateResult {
        return html`
            <label>Path length
                <input type="number" name="pathLength" min="0" max="16" value="${Preset}" placeholder="none" />
                <span class="hint">${Hint}</span>
            </label>
        `;
    }

    /** The CA a form has chosen to sign: the one picked, or the first that can. */
    function chosenIssuer(pki: PKICertificates, FormId: string, ForACA: boolean): PKICertificate | undefined {
        const all = signers(pki.certificates, ForACA);
        return all.find(ca => ca.id === issuerChosen[FormId]) ?? all[0];
    }

    /**
     * Who signs it - and the password of its key, asked for only where
     * the CA chosen has one: a field that is not shown is no field of the
     * form, and sends nothing.
     */
    function issuerField(pki: PKICertificates, ForACA: boolean, FormId: string): TemplateResult {

        const chosen  = chosenIssuer(pki, FormId, ForACA);
        const locked  = chosen?.keyEncrypted ?? false;

        return html`
            <label>Signed by
                <select name="issuer" required
                        @change=${(event: Event) => { issuerChosen[FormId] = (event.currentTarget as HTMLSelectElement).value; Context.draw(); }}>
                    ${repeat(signers(pki.certificates, ForACA), ca => ca.id, ca => html`
                        <option value="${ca.id}" ?selected=${ca.id === chosen?.id}>${ca.commonName} - ${kindOf(ca)}, until ${day(ca.notAfter)}${ca.keyEncrypted ? ', its key with a password' : ''}</option>
                    `)}
                </select>
                <span class="hint">A CA of this PKI that is valid now and whose key is here.</span>
            </label>
            <label class="issuer-key-password" ?hidden=${!locked}>Password of its key
                <input type="password" name="issuerKeyPassword" autocomplete="off" ?disabled=${!locked} ?required=${locked} />
                <span class="hint">The key of '${chosen?.commonName ?? ''}' has a password, and signs nothing without it.</span>
            </label>
        `;

    }

    /** What the key of a certificate of ISO 15118-2 is, said where the form would ask for one. */
    function v2gKeyNote(): TemplateResult {
        return html`<p class="hint v2g-key">Its key is ECC P-256, and every signature ECDSA with SHA-256: the one ISO 15118-2 has.</p>`;
    }

    /** The two keys ISO 15118-20 allows: secp521r1 (ECDSA with SHA-512) and Ed448. */
    function v2g20KeyField(Preset: string): TemplateResult {
        const chosen = Preset === 'ed448' ? 'ed448' : 'ecc-p521';
        return html`
            <label>Key (ISO 15118-20)
                <select name="keyAlgorithm">
                    <option value="ecc-p521" ?selected=${chosen === 'ecc-p521'}>ECC P-521 (secp521r1, ECDSA with SHA-512)</option>
                    <option value="ed448"    ?selected=${chosen === 'ed448'}>Ed448</option>
                </select>
                <span class="hint">ISO 15118-20 signs with secp521r1 or Ed448, up to 1,600 bytes per certificate.</span>
            </label>
        `;
    }

    /** What a form says where there is nothing to sign with yet. */
    function noSigner(pki: PKICertificates, ForACA: boolean): TemplateResult | null {

        if (signers(pki.certificates, ForACA).length > 0)
            return null;

        return html`
            <p class="hint">
                There is no CA here that could sign it: none that is valid now, has its key in this PKI${ForACA ? ' and may have a CA below it' : ''}.
                ${Context.mayMakeCAs ? html`<button type="button" class="btn small" @click=${() => Context.showTab('root-ca')}>Make a root CA</button>` : nothing}
            </p>
        `;

    }

    function afterMade(Id: string): void {
        delete issuerChosen[Id];
        if (Id === 'csr') {
            csrPreview  = null;
            csrProblem  = '';
        }
    }

    function dispose(): void {
        clearTimeout(csrTimer);
    }

    // ------------------------------------------------------------------
    // A root CA
    // ------------------------------------------------------------------

    function rootCAView(pki: PKICertificates): TemplateResult {
        return html`
            <section class="card">

                <h2><i class="fa-solid fa-crown"></i> New root CA</h2>

                <p class="hint">
                    A new key, and a certificate it signs itself: what everything below it is believed through.
                    Its private key stays in this PKI and never leaves it through this page.
                </p>

                <form id="root-ca-form" class="form-stack" @submit=${onRootCA}>
                    ${subjectFields()}
                    <label>ISO 15118
                        <select name="v2g" @change=${(event: Event) => { rootV2G = (event.currentTarget as HTMLSelectElement).value as V2GDomain | ''; Context.draw(); }}>
                            <option value="" ?selected=${rootV2G === ''}>none - a root of X.509 of its own</option>
                            ${v2gRoots.map(([ domain, words ]) => html`<option value="${domain}" ?selected=${rootV2G === domain}>${words}</option>`)}
                        </select>
                        <span class="hint">
                            A root of Plug & Charge, ISO 15118-2 or ISO 15118-20: below it, certificates of that edition
                            only - with its keys, extensions and size limit.
                        </span>
                    </label>
                    ${rootV2G !== '' ? html`
                        <label>ISO 15118 edition
                            <select name="v2gVersion" @change=${(event: Event) => { rootV2GVersion = (event.currentTarget as HTMLSelectElement).value as ISO15118Version; Context.draw(); }}>
                                <option value="15118-2"  ?selected=${rootV2GVersion === '15118-2'}>ISO 15118-2 (secp256r1, max 800 bytes)</option>
                                <option value="15118-20" ?selected=${rootV2GVersion === '15118-20'}>ISO 15118-20 (secp521r1 or Ed448, max 1,600 bytes)</option>
                            </select>
                        </label>` : nothing}
                    ${rootV2G !== ''
                          ? (rootV2GVersion === '15118-20' ? v2g20KeyField('ecc-p521') : v2gKeyNote())
                          : keyField(pki, 'ecc-p384')}
                    ${validityField(pki, 3650, 'Ten years is usual for a root; nothing below it may outlive it.')}
                    ${pathLengthField('', 'How many sub-CAs may stand below it, one below the other. Empty for any number.')}
                    ${newPasswordFields(Context.minPasswordLength(), 'Without one, whoever can read the directory of this PKI can sign as this root.')}
                    ${formActions('root-ca', 'Make the root CA')}
                </form>

            </section>
        `;
    }

    function onRootCA(event: SubmitEvent): void {

        event.preventDefault();

        const form         = event.currentTarget as HTMLFormElement;
        const keyPassword  = newPasswordOf(Context.content, form, 'root-ca');

        if (keyPassword === undefined)
            return;

        // Read before the form is held still: a disabled field is no
        // field of the form any more.
        const v2g         = (field(form, 'v2g') || null) as V2GDomain | null;
        const v2gVersion  = v2g ? ((field(form, 'v2gVersion') || '15118-2') as ISO15118Version) : null;

        const request  = {
            subject:       subjectOf(form),
            keyAlgorithm:  v2g && v2gVersion !== '15118-20' ? 'ecc-p256' : field(form, 'keyAlgorithm'),
            validDays:     numberField(form, 'validDays'),
            pathLength:    field(form, 'pathLength') === '' ? null : numberField(form, 'pathLength'),
            keyPassword,
            v2g,
            v2gVersion
        };

        void Context.make(form, 'root-ca', () => api.pki.rootCA(request),
                          created => { rootV2G = ''; rootV2GVersion = '15118-2'; return `Made the ${kindOf(created)} '${created.commonName}'.`; });

    }

    // ------------------------------------------------------------------
    // A sub-CA
    // ------------------------------------------------------------------

    function subCAView(pki: PKICertificates): TemplateResult {

        const issuer   = chosenIssuer(pki, 'sub-ca', true);
        const domains  = issuer?.v2g ? subCADomainsBelow(issuer) : [];
        const version  = issuer?.v2g ? (issuer.v2gVersion ?? '15118-2') : null;

        return html`
            <section class="card">

                <h2><i class="fa-solid fa-sitemap"></i> New sub-CA</h2>

                <p class="hint">
                    A new key, and a certificate a CA of this PKI signs for it: a CA that signs in its turn - the
                    CA of the charging stations of one operator, say, below the root of all of them.
                </p>

                ${noSigner(pki, true) ?? html`
                    <form id="sub-ca-form" class="form-stack" @submit=${onSubCA}>
                        ${issuerField(pki, true, 'sub-ca')}
                        ${domains.length > 0 ? html`
                            <label>Domain (${v2gVersionLabel(version)})
                                <select name="v2g">
                                    ${domains.map(domain => html`<option value="${domain}">${domain} sub-CA</option>`)}
                                </select>
                                <input type="hidden" name="v2gVersion" value="${version ?? '15118-2'}" />
                                <span class="hint">
                                    Below a CA of ${v2gVersionLabel(version)}, a sub-CA of ${v2gVersionLabel(version)}: of path length 1 below a root and 0 below a
                                    sub-CA - two at most.
                                </span>
                            </label>` : nothing}
                        ${subjectFields()}
                        ${domains.length > 0
                              ? (version === '15118-20' ? v2g20KeyField(issuer?.keyAlgorithm ?? 'ecc-p521') : v2gKeyNote())
                              : keyField(pki, 'ecc-p384')}
                        ${validityField(pki, domains.length > 0 ? 1460 : 1825, 'No longer than the CA that signs it.')}
                        ${domains.length > 0 ? nothing : pathLengthField('0', '0 lets it sign certificates for servers and clients and no CA; empty, as many as its CA allows.')}
                        ${newPasswordFields(Context.minPasswordLength(), 'Without one, whoever can read the directory of this PKI can sign as this sub-CA.')}
                        ${formActions('sub-ca', 'Make the sub-CA')}
                    </form>
                `}

            </section>
        `;
    }

    function onSubCA(event: SubmitEvent): void {

        event.preventDefault();

        const form         = event.currentTarget as HTMLFormElement;
        const keyPassword  = newPasswordOf(Context.content, form, 'sub-ca');

        if (keyPassword === undefined)
            return;

        const v2g         = (field(form, 'v2g') || null) as V2GDomain | null;
        const v2gVersion  = v2g ? ((field(form, 'v2gVersion') || '15118-2') as ISO15118Version) : null;

        const request  = {
            issuer:             field(form, 'issuer'),
            issuerKeyPassword:  issuerPasswordOf(form),
            subject:            subjectOf(form),
            keyAlgorithm:       v2g && v2gVersion !== '15118-20' ? 'ecc-p256' : field(form, 'keyAlgorithm'),
            validDays:          numberField(form, 'validDays'),
            pathLength:         v2g || field(form, 'pathLength') === '' ? null : numberField(form, 'pathLength'),
            keyPassword,
            v2g,
            v2gVersion
        };

        void Context.make(form, 'sub-ca', () => api.pki.subCA(request),
                          created => `Made the ${kindOf(created)} '${created.commonName}' below '${Context.commonNameOf(created.issuerId)}'.`);

    }

    // ------------------------------------------------------------------
    // A server's or a client's certificate
    // ------------------------------------------------------------------

    function issueView(pki: PKICertificates): TemplateResult {

        const issuer        = chosenIssuer(pki, 'issue', false);
        const issuerDomain  = issuer?.v2g ?? null;
        const domain        = issuerDomain ? leafDomainBelow(issuerDomain) : null;
        const version       = domain ? (issuer?.v2gVersion ?? '15118-2') : null;

        return html`
            <section class="card">

                <h2><i class="fa-solid fa-file-signature"></i> New certificate</h2>

                <p class="hint">
                    A new key, and a certificate for it below a CA of this PKI: for a server - a CSMS, a local
                    controller - or for a client - a charging station towards its CSMS. The key can be downloaded
                    from its details once it is made.
                </p>

                ${noSigner(pki, false) ?? html`
                    <form id="issue-form" class="form-stack" @submit=${onIssue}>
                        ${issuerField(pki, false, 'issue')}
                        ${domain ? html`
                            <label>For
                                <select name="v2g">
                                    <option value="${domain}">${leafWords(domain)} (${v2gVersionLabel(version)})</option>
                                </select>
                                <input type="hidden" name="v2gVersion" value="${version ?? '15118-2'}" />
                                <span class="hint">
                                    What a CA of ${v2gVersionLabel(version)} signs: its domain, ${domain}, first in the subject, and no other
                                    names - its common name is who it is${domain === 'CPO' ? ', the EVSE ID of the charging station' : domain === 'MO' ? ', the EMAID of the contract' : ''}.
                                </span>
                            </label>` : html`
                            <label>For
                                <select name="profile">
                                    <option value="server">a server (TLS server authentication)</option>
                                    <option value="client">a client (TLS client authentication)</option>
                                </select>
                            </label>`}
                        ${subjectFields()}
                        ${domain ? nothing : html`
                            <label>Other names
                                <textarea name="names" rows="3" spellcheck="false" autocomplete="off" placeholder="csms.example.org&#10;192.168.1.10"></textarea>
                                <span class="hint">
                                    Host names, IP addresses, mail addresses or URIs, one per line. A server certificate
                                    without any gets its common name, where that reads as a host name.
                                </span>
                            </label>`}
                        ${domain
                              ? (version === '15118-20' ? v2g20KeyField(issuer?.keyAlgorithm ?? 'ecc-p521') : v2gKeyNote())
                              : keyField(pki, 'ecc-p256')}
                        ${validityField(pki, 365, 'No longer than the CA that signs it.')}
                        ${newPasswordFields(Context.minPasswordLength(), 'With one, the key is downloaded encrypted, and whatever opens it asks for it.')}
                        ${formActions('issue', 'Make the certificate')}
                    </form>
                `}

            </section>
        `;
    }

    function onIssue(event: SubmitEvent): void {

        event.preventDefault();

        const form         = event.currentTarget as HTMLFormElement;
        const keyPassword  = newPasswordOf(Context.content, form, 'issue');

        if (keyPassword === undefined)
            return;

        const v2g         = (field(form, 'v2g') || null) as V2GDomain | null;
        const v2gVersion  = v2g ? ((field(form, 'v2gVersion') || '15118-2') as ISO15118Version) : null;

        const request  = {
            issuer:                   field(form, 'issuer'),
            issuerKeyPassword:        issuerPasswordOf(form),
            keyPassword,
            profile:                  (v2g ? (v2g === 'CPO' ? 'server' : 'client') : field(form, 'profile')) as 'server' | 'client',
            subject:                  subjectOf(form),
            keyAlgorithm:             v2g && v2gVersion !== '15118-20' ? 'ecc-p256' : field(form, 'keyAlgorithm'),
            validDays:                numberField(form, 'validDays'),
            subjectAlternativeNames:  v2g ? [] : namesIn(field(form, 'names', false)),
            v2g,
            v2gVersion
        };

        void Context.make(form, 'issue', () => api.pki.issue(request),
                          created => `Made the ${kindOf(created)} certificate '${created.commonName}' below '${Context.commonNameOf(created.issuerId)}'.`);

    }

    // ------------------------------------------------------------------
    // A CSR
    // ------------------------------------------------------------------

    function csrPreviewView(): TemplateResult | typeof nothing {

        if (csrProblem.length > 0)
            return html`<div class="form-error" id="csr-problem">${csrProblem}</div>`;

        if (csrPreview === null)
            return nothing;

        const csr = csrPreview;

        return html`
            <div class="csr-preview" id="csr-preview">
                <div class="kv"><span class="k">Subject</span><span class="v"><code>${csr.subject}</code></span></div>
                <div class="kv"><span class="k">Key</span><span class="v">
                    ${keyName(csr.keyAlgorithm)}
                    ${csr.keySupported ? nothing : html`<span class="chip warn">not signed here</span>`}
                </span></div>
                <div class="kv"><span class="k">Other names</span><span class="v">
                    ${csr.subjectAlternativeNames.length > 0 ? csr.subjectAlternativeNames.map(name => html`<code>${name}</code> `) : html`<span class="muted">none</span>`}
                </span></div>
                <div class="kv"><span class="k">Signature</span><span class="v">
                    ${csr.signatureValid ? html`<span class="chip ok">holds</span>` : html`<span class="chip warn">does not hold - it will not be signed</span>`}
                </span></div>
            </div>
        `;

    }

    /** Ask the PKI what the CSR in the box says, once typing has paused. */
    function inspectSoon(Text: string): void {

        clearTimeout(csrTimer);

        csrTimer = setTimeout(() => void inspect(Text), 400);

    }

    async function inspect(Text: string): Promise<void> {

        if (Text.trim().length === 0) {
            csrPreview = null;
            csrProblem = '';
            Context.draw();
            return;
        }

        try
        {
            const inspection = await api.pki.inspectCSR(Text);
            if (Context.isCancelled())
                return;
            csrPreview = inspection;
            csrProblem = '';
        }
        catch (problem)
        {
            if (Context.isCancelled())
                return;
            csrPreview = null;
            csrProblem = errorMessage(problem);
        }

        Context.draw();

    }

    function csrView(pki: PKICertificates): TemplateResult {

        const issuer   = chosenIssuer(pki, 'csr', false);
        const domain   = issuer?.v2g ? leafDomainBelow(issuer.v2g) : null;
        const version  = domain ? (issuer?.v2gVersion ?? '15118-2') : null;
        const subCAs   = issuer?.v2g && issuer.pathLength !== 0 ? subCADomainsBelow(issuer) : [];

        return html`
            <section class="card">

                <h2><i class="fa-solid fa-file-import"></i> Sign a CSR</h2>

                <p class="hint">
                    A certificate below a CA of this PKI for the key of a certificate signing request - a charging
                    station's, which wants a new client certificate for its CSMS. Who it is about is what the CSR
                    says; what it may be used for is what is chosen here, whatever the CSR asked for.
                </p>

                ${noSigner(pki, false) ?? html`
                    <form id="csr-form" class="form-stack" @submit=${onCSR}>

                        ${issuerField(pki, false, 'csr')}

                        <label>Sign it as
                            ${domain ? html`
                                <select name="as">
                                    ${Context.maySign ? html`<option value="${domain === 'CPO' ? 'server' : 'client'}:${domain}">${leafWords(domain)} (${v2gVersionLabel(version)})</option>` : nothing}
                                    ${Context.mayMakeCAs ? subCAs.map(one => html`<option value="subCA:${one}">a ${one} sub-CA of ${v2gVersionLabel(version)}, whose key is somewhere else</option>`) : nothing}
                                </select>
                                <input type="hidden" name="v2gVersion" value="${version ?? '15118-2'}" />
                                <span class="hint">Its domain is put first in its subject where the CSR names none; a CSR of another domain is not signed.</span>` : html`
                                <select name="profile">
                                    ${Context.maySign ? html`
                                        <option value="client">a client certificate</option>
                                        <option value="server">a server certificate</option>` : nothing}
                                    ${Context.mayMakeCAs ? html`<option value="subCA">a sub-CA, whose key is somewhere else</option>` : nothing}
                                </select>`}
                        </label>

                        <label>CSR
                            ${pemBox({
                                id:           'csr-text',
                                name:         'csr',
                                rows:         8,
                                placeholder:  '-----BEGIN CERTIFICATE REQUEST-----',
                                accept:       '.csr,.req,.pem,.txt',
                                onFiles:      async (files, box) => {
                                                  for (const file of files)
                                                      appendText(box, await file.text());
                                              },
                                onChanged:    box => inspectSoon(box.value)
                            })}
                        </label>

                        ${csrPreviewView()}

                        ${domain ? nothing : html`
                            <label class="checkbox">
                                <input type="checkbox" name="takeNames" checked />
                                Take over the other names the CSR asks for
                            </label>

                            <label>Other names besides
                                <textarea name="names" rows="2" spellcheck="false" autocomplete="off"></textarea>
                                <span class="hint">Host names, IP addresses, mail addresses or URIs, one per line.</span>
                            </label>`}

                        ${validityField(pki, 365, 'No longer than the CA that signs it.')}
                        ${Context.mayMakeCAs && !domain ? pathLengthField('0', 'For a sub-CA only: how many CAs may stand below it.') : nothing}

                        ${formActions('csr', 'Sign it')}

                    </form>
                `}

            </section>
        `;
    }

    function onCSR(event: SubmitEvent): void {

        event.preventDefault();

        const form = event.currentTarget as HTMLFormElement;

        // Of ISO 15118: "profile:domain", one choice for both.
        const [ v2gProfile, v2gDomain ] = field(form, 'as').split(':');
        const v2g                       = (v2gDomain || null) as V2GDomain | null;
        const v2gVersion                = v2g ? ((field(form, 'v2gVersion') || '15118-2') as ISO15118Version) : null;

        const request = {
            issuer:                       field(form, 'issuer'),
            issuerKeyPassword:            issuerPasswordOf(form),
            profile:                      (v2g ? v2gProfile : field(form, 'profile')) as 'subCA' | 'server' | 'client',
            csr:                          field(form, 'csr'),
            validDays:                    numberField(form, 'validDays'),
            subjectAlternativeNames:      v2g ? [] : namesIn(field(form, 'names', false)),
            takeSubjectAlternativeNames:  v2g ? false : isChecked(form, 'takeNames'),
            pathLength:                   v2g || field(form, 'pathLength') === '' ? null : numberField(form, 'pathLength'),
            v2g,
            v2gVersion
        };

        void Context.make(form, 'csr', () => api.pki.signCSR(request),
                          created => `Signed the CSR of '${created.commonName}' as a ${kindOf(created)} below '${Context.commonNameOf(created.issuerId)}'.`);

    }

    return { rootCAView, subCAView, issueView, csrView, afterMade, dispose };

}
