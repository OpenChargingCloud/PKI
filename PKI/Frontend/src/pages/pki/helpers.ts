import type { CertificateProfile,
              ISO15118Version,
              PKICertificate,
              RevocationReason,
              SubjectName,
              V2GDomain } from '../../api/client';
import { must } from '@node/html';
import { field } from '@node/ui';
import { html, type TemplateResult } from '@node/view';

/** What a profile is called in a sentence and on a chip. */
export const profileWords: Record<CertificateProfile, string> = {
    rootCA:  'root CA',
    subCA:   'sub-CA',
    server:  'server',
    client:  'client'
};

/** What a certificate of ISO 15118 is called, by its profile and its domain. */
export function v2gWords(Profile: CertificateProfile, Domain: V2GDomain): string {

    if (Profile === 'rootCA')
        return `${Domain} root CA`;

    if (Profile === 'subCA')
        return `${Domain} sub-CA`;

    switch (Domain) {
        case 'CPO':  return 'SECC';
        case 'MO':   return 'contract';
        case 'OEM':  return 'OEM provisioning';
        case 'CPS':  return 'CPS';
        default:     return `${Domain} ${profileWords[Profile]}`;
    }

}

/** What a certificate is on its chip: its profile - or what ISO 15118 calls it. */
export function kindOf(Certificate: { profile: CertificateProfile; v2g: V2GDomain | null }): string {
    return Certificate.v2g ? v2gWords(Certificate.profile, Certificate.v2g) : profileWords[Certificate.profile];
}

/** The roots of ISO 15118, and what each is for. */
export const v2gRoots: [ V2GDomain, string ][] = [
    [ 'V2G', 'a V2G root - charging station operators and their SECC certificates below it' ],
    [ 'MO',  'an MO root - mobility operators and their contract certificates'              ],
    [ 'OEM', 'an OEM root - car makers and the provisioning certificates of their cars'     ]
];

/** The domain of a certificate for a server or a client below a CA of ISO 15118: a SECC's below V2G, the CA's own below every other. */
export function leafDomainBelow(Domain: V2GDomain): V2GDomain {
    return Domain === 'V2G' ? 'CPO' : Domain;
}

/** What that certificate is, said in a form. */
export function leafWords(Domain: V2GDomain): string {
    switch (Domain) {
        case 'CPO':  return 'a SECC certificate - the charging station towards the car';
        case 'MO':   return 'a contract certificate';
        case 'OEM':  return 'an OEM provisioning certificate';
        default:     return 'the certificate of the certificate provisioning service';
    }
}

/** The domains a sub-CA may have below a CA of ISO 15118: any but CPO below a V2G root, the CA's own below every other. */
export function subCADomainsBelow(Issuer: PKICertificate): V2GDomain[] {
    return Issuer.v2g === null
               ? []
               : Issuer.profile === 'rootCA' && Issuer.v2g === 'V2G'
                     ? [ 'V2G', 'MO', 'OEM', 'CPS' ]
                     : [ Issuer.v2g ];
}

/** "15118-20" as "ISO 15118-20", anything else as "ISO 15118-2". */
export function v2gVersionLabel(Version?: ISO15118Version | null): string {
    return Version === '15118-20' ? 'ISO 15118-20' : 'ISO 15118-2';
}

/** "ecc-p256" as a person reads it: "ECC P-256", "ed448" as "Ed448". */
export function keyName(Algorithm: string): string {
    if (/^ed448$/i.test(Algorithm))
        return 'Ed448';
    const ecc = /^ecc-p(\d+)$/i.exec(Algorithm);
    const rsa = /^rsa-(\d+)$/i.exec(Algorithm);
    return ecc ? `ECC P-${ecc[1]}` : rsa ? `RSA ${rsa[1]}` : Algorithm;
}

/** Why a certificate was revoked, as a sentence says it. */
export const reasonWords: Record<RevocationReason, string> = {
    unspecified:           'no reason given',
    keyCompromise:         'its key was compromised',
    caCompromise:          'the key of a CA was compromised',
    affiliationChanged:    'who it is about changed',
    superseded:            'a new one replaces it',
    cessationOfOperation:  'it is not used any more',
    privilegeWithdrawn:    'what it allowed was withdrawn'
};

/** A day, as the browser's language writes it. */
export function day(Iso: string): string {
    const date = new Date(Iso);
    return Number.isNaN(date.getTime()) ? Iso : date.toLocaleDateString();
}

/** A moment, as the browser's language writes it. */
export function moment(Iso: string): string {
    const date = new Date(Iso);
    return Number.isNaN(date.getTime()) ? Iso : date.toLocaleString();
}

/** How many entries of the log are shown at first, and how many more each time. */
export const logPage = 50;

/** A fingerprint in pairs, as openssl and a browser show one. */
export function inPairs(Id: string): string {
    return Id.toUpperCase().match(/.{1,2}/g)?.join(':') ?? Id;
}

/** What a file is called that is about this certificate. */
export function fileName(Certificate: PKICertificate, Suffix: string): string {
    return (Certificate.commonName.replace(/[^A-Za-z0-9._-]+/g, '_') || Certificate.id.slice(0, 16)) + Suffix;
}

/** Hand the browser a text as a file to save. */
export function download(Name: string, Text: string): void {

    const url  = URL.createObjectURL(new Blob([ Text ], { type: 'application/x-pem-file' }));
    const link = document.createElement('a');

    link.href      = url;
    link.download  = Name;

    document.body.append(link);
    link.click();
    link.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1_000);

}

/** Hand the browser bytes, given as Base64, as a file to save. */
export function downloadBase64(Name: string, Base64: string, Type: string): void {

    const bytes = Uint8Array.from(atob(Base64), character => character.charCodeAt(0));
    const url   = URL.createObjectURL(new Blob([ bytes ], { type: Type }));
    const link  = document.createElement('a');

    link.href      = url;
    link.download  = Name;

    document.body.append(link);
    link.click();
    link.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1_000);

}

/** The names of a box of them: one per line, or separated by commas or spaces. */
export function namesIn(Text: string): string[] {
    return Text.split(/[\s,;]+/).map(name => name.trim()).filter(name => name.length > 0);
}

/** Who a new certificate is about, as its form says it: the empty fields left out. */
export function subjectOf(Form: HTMLFormElement): SubjectName {

    const subject: SubjectName = { commonName: field(Form, 'commonName') };

    for (const key of [ 'organization', 'organizationalUnit', 'country', 'state', 'locality' ] as const) {
        const value = field(Form, key);
        if (value.length > 0)
            subject[key] = key === 'country' ? value.toUpperCase() : value;
    }

    return subject;

}

/** The CAs that can sign now: valid, with their key here - and, for a CA below them, allowed to have one. */
export function signers(all: PKICertificate[], ForACA: boolean): PKICertificate[] {
    return all.filter(certificate => (certificate.profile === 'rootCA' || certificate.profile === 'subCA') &&
                                     certificate.hasPrivateKey &&
                                     certificate.status === 'valid' &&
                                     (!ForACA || certificate.pathLength !== 0));
}

export function formActions(Id: string, Label: string): TemplateResult {
    return html`
        <div class="form-actions">
            <button type="submit" class="btn primary">${Label}</button>
            <span id="${Id}-note"  class="form-notice" role="status"></span>
            <span id="${Id}-error" class="form-error"  role="alert"></span>
        </div>
    `;
}

/** A password for a key, and the same again: optional, and empty for none. */
export function newPasswordFields(MinLength: number, Hint: string, Label = 'Password of its key'): TemplateResult {
    return html`
        <div class="key-password-fields">
            <label>${Label}
                <input type="password" name="newPassword" minlength="${MinLength}" autocomplete="new-password" />
                <span class="hint">
                    Optional; ${MinLength} characters at least. ${Hint}
                    The PKI keeps no password: one that is forgotten makes the key useless.
                </span>
            </label>
            <label>The password again
                <input type="password" name="newPasswordAgain" autocomplete="new-password" />
            </label>
        </div>
    `;
}

/**
 * The password a form gives a key: null for none - or undefined, and
 * said beside the form, where the two typed are not the same.
 */
export function newPasswordOf(Content: HTMLElement, Form: HTMLFormElement, Id: string): string | null | undefined {

    const password = field(Form, 'newPassword', false);

    if (password !== field(Form, 'newPasswordAgain', false)) {
        must<HTMLElement>(Content, `#${Id}-error`).textContent = 'The two passwords are not the same.';
        return undefined;
    }

    return password.length > 0 ? password : null;

}

/** The password of the key of the CA that signs, where the form asks for it. */
export function issuerPasswordOf(Form: HTMLFormElement): string | null {
    const password = field(Form, 'issuerKeyPassword', false);
    return password.length > 0 ? password : null;
}
