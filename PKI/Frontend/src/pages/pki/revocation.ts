import { api, type RevocationOverview } from '../../api/client';
import { must } from '@node/html';
import { errorMessage, field, whileSaving } from '@node/ui';
import { html, nothing, repeat, type TemplateResult } from '@node/view';

import { formActions, moment, profileWords, reasonWords } from './helpers';

export interface RevocationTabContext {
    content:          HTMLElement;
    mayMakeCAs:       boolean;
    isCancelled:      () => boolean;
    draw:             () => void;
    openCertificate:  (id: string) => void;
}

export interface RevocationTab {
    view:      () => TemplateResult;
    load:      () => Promise<void>;
    overview:  () => RevocationOverview | null;
}

/**
 * The revocation tab: where certificates find their CRL and OCSP responder,
 * how each CA's CRL and responder stand, and every certificate revoked.
 */
export function createRevocationTab(Context: RevocationTabContext): RevocationTab {

    let revocation:        RevocationOverview | null = null;
    let revocationProblem                            = '';

    async function onPublicURL(event: SubmitEvent): Promise<void> {

        event.preventDefault();

        const form   = event.currentTarget as HTMLFormElement;
        const error  = must<HTMLElement>(Context.content, '#public-url-error');
        const url    = field(form, 'publicURL');

        error.textContent = '';

        try
        {
            revocation = await whileSaving(Context.content, must<HTMLElement>(Context.content, '#public-url-note'),
                                           () => api.pki.setPublicURL(url.length > 0 ? url : null));
            Context.draw();
            must<HTMLElement>(Context.content, '#public-url-note').textContent = 'Saved.';
        }
        catch (problem)
        {
            error.textContent = errorMessage(problem);
        }

    }

    async function load(): Promise<void> {

        try
        {
            const loaded = await api.pki.revocation();
            if (Context.isCancelled())
                return;
            revocation         = loaded;
            revocationProblem  = '';
        }
        catch (problem)
        {
            if (Context.isCancelled())
                return;
            revocationProblem = `What the PKI revoked could not be loaded: ${errorMessage(problem)}`;
        }

        Context.draw();

    }

    function view(): TemplateResult {

        if (revocationProblem.length > 0)
            return html`<div class="error-box">${revocationProblem}</div>`;

        if (revocation === null)
            return html`<div class="loading">Loading ...</div>`;

        const overview = revocation;

        return html`
            <section class="card" id="pki-revocation">

                <h2><i class="fa-solid fa-ban"></i> Revocation</h2>

                <p class="hint">
                    Whoever checks a certificate of this PKI asks whether it was revoked: in the CRL of its CA, or of the
                    OCSP responder - both open to everybody, without signing in. A certificate made below a CA names
                    where they are, once the PKI is told the address it is reached at from outside.
                </p>

                <form id="public-url-form" class="form-stack" @submit=${onPublicURL}>
                    <label>The address the PKI is reached at
                        <input name="publicURL" type="url" placeholder="http://pki.example.org" .value=${overview.publicURL ?? ''} ?disabled=${!Context.mayMakeCAs} />
                        <span class="hint">
                            http rather than https serves most of whoever checks: a CRL and an OCSP response are signed. Empty for none -
                            then certificates name no CRL and no responder. What is made already keeps what it names.
                        </span>
                    </label>
                    ${Context.mayMakeCAs ? formActions('public-url', 'Save the address') : nothing}
                </form>

                ${overview.ocspURL !== null ? html`
                    <div class="kv"><span class="k">OCSP responder</span><span class="v"><code id="pki-ocsp-url">${overview.ocspURL}</code></span></div>
                    <div class="kv"><span class="k">CRL of a CA</span><span class="v"><code>${overview.crlURL}</code></span></div>` : html`
                    <div class="notice" id="pki-no-public-url">Certificates made now name no CRL and no OCSP responder: the PKI was told no address it is reached at.</div>`}

                <h3>The CAs</h3>

                ${overview.cas.length === 0 ? html`<p class="hint">This PKI has no CA yet.</p>` : html`
                    <div class="table-scroll">
                        <table class="records pki-revocation-cas">
                            <thead><tr><th>CA</th><th>CRL</th><th>In it</th><th>Until</th><th>OCSP responder until</th><th>Signed anew</th></tr></thead>
                            <tbody>
                                ${repeat(overview.cas, ca => ca.id, ca => html`
                                    <tr data-id="${ca.id}" class="clickable" @click=${() => Context.openCertificate(ca.id)}>
                                        <td class="common-name">${ca.commonName} <span class="chip">${profileWords[ca.profile]}</span></td>
                                        <td>${ca.crl ? `#${ca.crl.number}` : html`<span class="chip warn">none</span>`}</td>
                                        <td>${ca.crl?.entries ?? ''}</td>
                                        <td>${ca.crl?.nextUpdate ? moment(ca.crl.nextUpdate) : ''}</td>
                                        <td>${ca.responder ? moment(ca.responder.notAfter) : html`<span class="chip warn">none</span>`}</td>
                                        <td>${ca.automatic
                                                  ? html`<span class="chip ok">by itself</span>`
                                                  : ca.hasKey ? html`<span class="chip warn">with its password</span>` : html`<span class="muted">its key is not here</span>`}</td>
                                    </tr>
                                `)}
                            </tbody>
                        </table>
                    </div>`}

                <h3>Revoked</h3>

                ${overview.revoked.length === 0 ? html`<p class="hint">Nothing was revoked.</p>` : html`
                    <div class="table-scroll">
                        <table class="records pki-revoked">
                            <thead><tr><th>Revoked</th><th>Common name</th><th>Below</th><th>Why</th><th>By</th></tr></thead>
                            <tbody>
                                ${repeat(overview.revoked, one => one.id, one => html`
                                    <tr data-id="${one.id}" class="${one.inPKI ? 'clickable' : ''}"
                                        @click=${() => { if (one.inPKI) Context.openCertificate(one.id); }}>
                                        <td>${moment(one.revokedAt)}</td>
                                        <td class="common-name">${one.commonName}${one.inPKI ? nothing : html` <span class="chip warn">deleted</span>`}</td>
                                        <td>${one.issuer ?? ''}</td>
                                        <td>${reasonWords[one.reason]}</td>
                                        <td>${one.revokedBy ?? ''}</td>
                                    </tr>
                                `)}
                            </tbody>
                        </table>
                    </div>`}

            </section>
        `;

    }

    return { view, load, overview: () => revocation };

}
