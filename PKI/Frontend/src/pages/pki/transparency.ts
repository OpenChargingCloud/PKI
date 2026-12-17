import { api,
         apiURL,
         type LogEntry,
         type TransparencyLog } from '../../api/client';
import { must } from '@node/html';
import { copyText, errorMessage } from '@node/ui';
import { html, nothing, repeat, type TemplateResult } from '@node/view';

import { download, kindOf, logPage, moment } from './helpers';

export interface TransparencyTabContext {
    content:          HTMLElement;
    isCancelled:      () => boolean;
    draw:             () => void;
    openCertificate:  (id: string) => void;
}

export interface TransparencyTab {
    view:  () => TemplateResult;
    load:  () => Promise<void>;
}

/**
 * The transparency log tab: every certificate the PKI signed, in the order
 * it signed them - a deleted one too - with the address a monitor reads it
 * at, and what the log signed last.
 */
export function createTransparencyTab(Context: TransparencyTabContext): TransparencyTab {

    let log:         TransparencyLog | null = null;
    let logEntries:  LogEntry[]             = [];
    let logShown                            = logPage;
    let logProblem                          = '';

    /** Where a monitor reads the log: the base RFC 6962 puts "/ct/v1/get-sth" and the rest below. */
    function logAddress(): string {
        return new URL(apiURL('/pki/transparency'), location.href).href;
    }

    async function copyLog(Button: HTMLButtonElement, Text: string): Promise<void> {
        must<HTMLElement>(Context.content, '#pki-transparency-note').textContent = await copyText(Text);
        Button.blur();
    }

    /** The log, and its newest entries - as many as are shown - the newest first. */
    async function load(): Promise<void> {

        try
        {

            const loaded  = await api.pki.transparency();
            const start   = Math.max(0, loaded.treeSize - logShown);
            const listed  = loaded.treeSize > 0 ? (await api.pki.logEntries(start, loaded.treeSize - 1)).entries : [];

            if (Context.isCancelled())
                return;

            log         = loaded;
            logEntries  = [ ...listed ].reverse();
            logProblem  = '';

        }
        catch (problem)
        {
            if (Context.isCancelled())
                return;
            logProblem = `The transparency log could not be loaded: ${errorMessage(problem)}`;
        }

        Context.draw();

    }

    function view(): TemplateResult {

        if (logProblem.length > 0)
            return html`<div class="error-box">${logProblem}</div>`;

        if (log === null)
            return html`<div class="loading">Loading ...</div>`;

        const theLog  = log;
        const first   = logEntries.length > 0 ? logEntries[logEntries.length - 1]!.index : 0;

        return html`
            <section class="card" id="pki-transparency">

                <h2><i class="fa-solid fa-scroll"></i> Transparency log</h2>

                <p class="hint">
                    Every certificate this PKI signed, in the order it signed them, in a Merkle tree whose head
                    the log signs - as RFC 6962 has a certificate transparency log do it. Nothing is ever taken
                    out of it: a certificate deleted from the PKI stays in its log. A monitor reads it at the
                    address below, signed in with an API key of an account that may look at the certificates.
                </p>

                ${theLog.broken ? html`
                    <div class="error-box" id="pki-transparency-broken">
                        The log is broken, and the PKI signs nothing until it is repaired: ${theLog.problems.join(' ')}
                    </div>` : theLog.problems.length > 0 ? html`
                    <div class="notice">${theLog.problems.join(' ')}</div>` : nothing}

                <div class="kv"><span class="k">Address</span><span class="v"><code id="pki-transparency-address">${logAddress()}</code></span></div>
                <div class="kv"><span class="k">Log ID</span><span class="v fingerprint">${theLog.logId}</span></div>
                <div class="kv"><span class="k">Certificates</span><span class="v">${theLog.treeSize}</span></div>
                ${theLog.sth !== null ? html`
                    <div class="kv"><span class="k">Newest tree head</span><span class="v">
                        ${theLog.sth.tree_size} certificate(s), signed ${theLog.signedAt !== null ? moment(theLog.signedAt) : ''}
                    </span></div>
                    <div class="kv"><span class="k">Root hash</span><span class="v fingerprint">${theLog.sth.sha256_root_hash}</span></div>` : nothing}

                <div class="pki-actions">
                    <button type="button" class="btn small" id="pki-transparency-copy-address"
                            @click=${(event: Event) => void copyLog(event.currentTarget as HTMLButtonElement, logAddress())}>
                        <i class="fa-solid fa-copy"></i> Copy the address
                    </button>
                    <button type="button" class="btn small" id="pki-transparency-download-key"
                            @click=${() => download('transparency-log.pub.pem', theLog.publicKey)}>
                        <i class="fa-solid fa-download"></i> Public key
                    </button>
                    <span class="form-notice" role="status" id="pki-transparency-note"></span>
                </div>

                ${logEntries.length === 0
                      ? html`<p class="hint">The log has no certificate yet.</p>`
                      : html`
                          <div class="table-scroll">
                            <table class="records pki-log">
                                <thead><tr><th>#</th><th>Logged</th><th>Profile</th><th>Common name</th><th>In the PKI</th></tr></thead>
                                <tbody>
                                    ${repeat(logEntries, entry => entry.index, entry => html`
                                        <tr data-index="${entry.index}" class="${entry.inPKI ? 'clickable' : ''}"
                                            @click=${() => { if (entry.inPKI) Context.openCertificate(entry.id); }}>
                                            <td>${entry.index}</td>
                                            <td>${moment(entry.loggedAt)}</td>
                                            <td><span class="chip ${entry.v2g ? 'on' : ''}">${entry.ocspResponder ? 'OCSP responder' : kindOf(entry)}</span>
                                                ${entry.precertificate ? html`<span class="muted precert" title="The log signed its precertificate, and the certificate carries the timestamp">precertificate</span>` : nothing}</td>
                                            <td class="common-name">${entry.commonName}</td>
                                            <td>${entry.ocspResponder
                                                      ? html`<span class="muted">beside its CA</span>`
                                                      : entry.inPKI ? html`<span class="chip ok">yes</span>` : html`<span class="chip warn">deleted</span>`}
                                                ${entry.revoked ? html`<span class="chip bad">revoked</span>` : nothing}</td>
                                        </tr>
                                    `)}
                                </tbody>
                            </table>
                          </div>
                          ${first > 0 ? html`
                              <button type="button" class="btn small" id="pki-transparency-older" @click=${() => { logShown += logPage; void load(); }}>
                                  Show older
                              </button>` : nothing}
                      `}

            </section>
        `;

    }

    return { view, load };

}
