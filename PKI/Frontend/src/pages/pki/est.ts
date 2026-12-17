import { api,
         type ESTOverview,
         type ESTProfile,
         type PKICertificates,
         type V2GDomain } from '../../api/client';
import { must } from '@node/html';
import { errorMessage, field, isChecked, numberField, whileSaving } from '@node/ui';
import { html, nothing, type TemplateResult } from '@node/view';

import { formActions, kindOf, leafDomainBelow, v2gVersionLabel, v2gWords } from './helpers';

export interface ESTTabContext {
    content:      HTMLElement;
    mayMakeCAs:   boolean;
    isCancelled:  () => boolean;
    draw:         () => void;
    getCurrent:   () => PKICertificates | null;
}

export interface ESTTab {
    view:  (pki: PKICertificates) => TemplateResult;
    load:  () => Promise<void>;
}

/**
 * The EST tab: what the EST server of RFC 7030 signs - without a label and at
 * each label - whether it asks for a TLS client certificate, and whether it
 * makes keys at serverkeygen.
 */
export function createESTTab(Context: ESTTabContext): ESTTab {

    let est:               ESTOverview | null                 = null;
    let estProblem                                            = '';
    let estLabels:         (ESTProfile & { label: string })[] = [];
    let estDefaultIssuer                                      = '';

    /** Where a client of EST is pointed: the server of this page, at "/.well-known/est". */
    function estAddress(Overview: ESTOverview): string {
        return `${location.origin}${Overview.path}`;
    }

    /** The CAs EST may sign with: every CA of the PKI. */
    function estIssuerOptions(pki: PKICertificates, Chosen: string | undefined): TemplateResult {
        return html`${pki.certificates.filter(certificate => certificate.profile === 'rootCA' || certificate.profile === 'subCA').map(ca => html`
            <option value="${ca.id}" ?selected=${ca.id === Chosen}>${ca.commonName} - ${kindOf(ca)}${ca.keyEncrypted ? ', its key with a password' : ''}</option>
        `)}`;
    }

    /** The domain of what EST signs below the given CA, where it is one of ISO 15118: what that CA signs. */
    function estDomainBelow(pki: PKICertificates, IssuerId: string): V2GDomain | null {
        const ca = pki.certificates.find(certificate => certificate.id === IssuerId);
        return ca?.v2g ? leafDomainBelow(ca.v2g) : null;
    }

    /** What EST signs as, for the given CA: a server's or a client's certificate to choose - or, below a CA of ISO 15118, what that CA signs. */
    function estAs(pki: PKICertificates, IssuerId: string, Profile: 'server' | 'client' | undefined, Name: string | null,
                   OnChange: (Profile: 'server' | 'client') => void): TemplateResult {

        const ca     = pki.certificates.find(certificate => certificate.id === IssuerId);
        const domain = ca?.v2g ? leafDomainBelow(ca.v2g) : null;

        if (domain)
            return html`<span class="chip on est-v2g">${v2gWords(domain === 'CPO' ? 'server' : 'client', domain)} - ${v2gVersionLabel(ca?.v2gVersion)}</span>`;

        return html`
            <select name=${Name ?? nothing} aria-label="As" ?disabled=${!Context.mayMakeCAs}
                    @change=${(event: Event) => OnChange((event.currentTarget as HTMLSelectElement).value as 'server' | 'client')}>
                <option value="client" ?selected=${Profile !== 'server'}>client</option>
                <option value="server" ?selected=${Profile === 'server'}>server</option>
            </select>`;

    }

    /** A profile of EST as it is sent: below a CA of ISO 15118, with the domain that CA signs and the profile of it. */
    function estProfileOf(pki: PKICertificates, Issuer: string, Profile: 'server' | 'client', ValidDays: number): ESTProfile {
        const domain = estDomainBelow(pki, Issuer);
        return domain
                   ? { issuer: Issuer, profile: domain === 'CPO' ? 'server' : 'client', validDays: ValidDays, v2g: domain }
                   : { issuer: Issuer, profile: Profile, validDays: ValidDays, v2g: null };
    }

    function takeEST(Overview: ESTOverview): void {
        est               = Overview;
        estLabels         = Object.entries(Overview.labels).map(([ label, profile ]) => ({ label, ...profile }));
        estDefaultIssuer  = Overview.issuer ?? '';
    }

    async function onEST(event: SubmitEvent): Promise<void> {

        event.preventDefault();

        const form   = event.currentTarget as HTMLFormElement;
        const error  = must<HTMLElement>(Context.content, '#est-error');

        error.textContent = '';

        const pki = Context.getCurrent();

        if (pki === null)
            return;

        const issuer   = field(form, 'issuer', false);
        const labels:  Record<string, ESTProfile> = {};

        for (const row of estLabels) {
            if (row.label.trim().length === 0) {
                error.textContent = 'Every label has a name.';
                return;
            }
            labels[row.label.trim()] = estProfileOf(pki, row.issuer, row.profile, row.validDays);
        }

        const profile  = form.querySelector<HTMLSelectElement>('select[name="profile"]')?.value === 'server' ? 'server' : 'client';

        const settings = {
            ...(issuer.length > 0 ? estProfileOf(pki, issuer, profile, numberField(form, 'validDays')) : {}),
            labels,
            tlsClientCertificates:  isChecked(form, 'tlsClientCertificates'),
            serverKeyGeneration:    isChecked(form, 'serverKeyGeneration')
        };

        try
        {
            const saved = await whileSaving(Context.content, must<HTMLElement>(Context.content, '#est-note'), () => api.pki.setEST(settings));
            takeEST(saved);
            Context.draw();
            must<HTMLElement>(Context.content, '#est-note').textContent = 'Saved.';
        }
        catch (problem)
        {
            error.textContent = errorMessage(problem);
        }

    }

    async function load(): Promise<void> {

        try
        {
            const loaded = await api.pki.est();
            if (Context.isCancelled())
                return;
            takeEST(loaded);
            estProblem = '';
        }
        catch (problem)
        {
            if (Context.isCancelled())
                return;
            estProblem = `What EST signs could not be loaded: ${errorMessage(problem)}`;
        }

        Context.draw();

    }

    function view(pki: PKICertificates): TemplateResult {

        if (estProblem.length > 0)
            return html`<div class="error-box">${estProblem}</div>`;

        if (est === null)
            return html`<div class="loading">Loading ...</div>`;

        const overview  = est;
        const address   = estAddress(overview);

        return html`
            <section class="card" id="pki-est">

                <h2><i class="fa-solid fa-robot"></i> Enrollment over Secure Transport</h2>

                <p class="hint">
                    EST of RFC 7030 signs the CSR of a charging station - or of whatever asks - without anybody here:
                    as what it is told below, whatever the CSR asks for. Who enrolls signs in with an API key or HTTP Basic,
                    as an account that may sign certificates of servers and clients - a backend in the <code>registrar</code> role,
                    say. A CA whose key has a password signs nothing over EST. Below a CA of ISO 15118, EST signs what that CA
                    signs - a SECC certificate below one of V2G, a contract certificate below one of MO - and asks a CSR for the
                    matching key at <code>csrattrs</code> (secp256r1 for ISO 15118-2, secp521r1 or Ed448 for ISO 15118-20).
                </p>

                <div class="kv"><span class="k">Address</span><span class="v"><code id="pki-est-address">${address}</code></span></div>
                <div class="kv"><span class="k">Signs</span><span class="v" id="pki-est-state">${overview.enabled
                    ? html`<span class="chip ok">yes</span>`
                    : html`<span class="chip warn">nothing</span> <span class="muted">until it is told a CA</span>`}</span></div>

                ${overview.issuers.filter(issuer => issuer.problem !== null).map(issuer => html`
                    <div class="notice est-problem">'${issuer.commonName ?? issuer.id}' signs nothing over EST: ${issuer.problem}</div>
                `)}

                <form id="est-form" class="form-stack" @submit=${onEST}>

                    <h3>Without a label - <code>${overview.path}/simpleenroll</code></h3>

                    <div class="est-profile">
                        <label>Signed by
                            <select name="issuer" ?disabled=${!Context.mayMakeCAs}
                                    @change=${(event: Event) => { estDefaultIssuer = (event.currentTarget as HTMLSelectElement).value; Context.draw(); }}>
                                <option value="" ?selected=${estDefaultIssuer === ''}>nobody - nothing is signed without a label</option>
                                ${estIssuerOptions(pki, estDefaultIssuer)}
                            </select>
                        </label>
                        <label>As
                            ${estAs(pki, estDefaultIssuer, overview.profile, 'profile', () => {})}
                        </label>
                        <label>Valid for (days)
                            <input type="number" name="validDays" min="1" max="${pki.maxValidityDays}" value="${overview.validDays ?? 365}" ?disabled=${!Context.mayMakeCAs} />
                        </label>
                    </div>

                    <h3>Labels - <code>${overview.path}/&lt;label&gt;/simpleenroll</code></h3>

                    ${estLabels.length === 0 ? html`<p class="hint">No label.</p>` : html`
                        <div class="table-scroll">
                            <table class="records est-labels">
                                <thead><tr><th>Label</th><th>Signed by</th><th>As</th><th>Days</th><th></th></tr></thead>
                                <tbody>
                                    ${estLabels.map((row, at) => html`
                                        <tr data-label="${row.label}">
                                            <td><input name="label-${at}" .value=${row.label} required pattern="[A-Za-z0-9][A-Za-z0-9_\\-]{0,63}" aria-label="Label" ?disabled=${!Context.mayMakeCAs}
                                                       @input=${(event: Event) => { row.label = (event.currentTarget as HTMLInputElement).value; }} /></td>
                                            <td><select aria-label="Signed by" ?disabled=${!Context.mayMakeCAs}
                                                        @change=${(event: Event) => { row.issuer = (event.currentTarget as HTMLSelectElement).value; Context.draw(); }}>
                                                    ${estIssuerOptions(pki, row.issuer)}
                                                </select></td>
                                            <td>${estAs(pki, row.issuer, row.profile, null, profile => { row.profile = profile; })}</td>
                                            <td><input type="number" min="1" max="${pki.maxValidityDays}" .value=${String(row.validDays)} aria-label="Days" ?disabled=${!Context.mayMakeCAs}
                                                       @input=${(event: Event) => { row.validDays = Number((event.currentTarget as HTMLInputElement).value); }} /></td>
                                            <td>${Context.mayMakeCAs ? html`<button type="button" class="btn small danger" @click=${() => { estLabels.splice(at, 1); Context.draw(); }}>Remove</button>` : nothing}</td>
                                        </tr>
                                    `)}
                                </tbody>
                            </table>
                        </div>`}

                    ${Context.mayMakeCAs ? html`
                        <div>
                            <button type="button" class="btn small" id="est-add-label"
                                    @click=${() => { estLabels.push({ label: '', issuer: est?.issuer ?? pki.certificates.find(one => one.profile === 'subCA' || one.profile === 'rootCA')?.id ?? '', profile: 'client', validDays: 365 }); Context.draw(); }}>
                                <i class="fa-solid fa-plus"></i> Add a label
                            </button>
                        </div>` : nothing}

                    <label class="checkbox">
                        <input type="checkbox" name="tlsClientCertificates" ?checked=${overview.tlsClientCertificates} ?disabled=${!Context.mayMakeCAs} />
                        Ask for a TLS client certificate: a certificate of this PKI renews itself at <code>simplereenroll</code>, nobody signed in
                    </label>
                    <span class="hint">
                        ${overview.https
                              ? 'Asked for, never demanded. A browser that has certificates of its own may ask which one to show.'
                              : 'Only where the PKI speaks HTTPS of its own: behind a proxy that ends TLS, the station renews with an API key.'}
                    </span>

                    <label class="checkbox">
                        <input type="checkbox" name="serverKeyGeneration" ?checked=${overview.serverKeyGeneration} ?disabled=${!Context.mayMakeCAs} />
                        Make the key at <code>serverkeygen</code>, for a station that cannot make one of its own
                    </label>
                    <span class="hint">
                        The key goes back with the certificate, unencrypted, over HTTPS only - the PKI's own, or that of a trusted
                        proxy in front - and stays in this PKI, as every key it makes does.
                    </span>

                    ${Context.mayMakeCAs ? formActions('est', 'Save') : nothing}

                </form>

            </section>
        `;

    }

    return { view, load };

}
