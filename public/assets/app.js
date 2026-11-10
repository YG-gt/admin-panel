// paranoia.matrix admin — dialogs, confirmations, password generator.
// Loaded from 'self' only; the CSP forbids inline scripts and event handlers.
(function () {
    'use strict';

    const byId = (id) => document.getElementById(id);

    /* ── Open / close dialogs ── */

    function fillUserDialog(dialog, trigger) {
        const data = trigger.dataset;
        const flags = (data.flags || '').split(' ');

        dialog.querySelectorAll('[data-fill-text]').forEach((el) => {
            el.textContent = data[el.dataset.fillText] || '';
        });
        dialog.querySelectorAll('[data-fill-value]').forEach((el) => {
            el.value = data[el.dataset.fillValue] || '';
        });
        dialog.querySelectorAll('[data-when]').forEach((el) => {
            const needed = el.dataset.when.split(' ');
            el.hidden = !needed.every((flag) => flags.includes(flag));
        });
        dialog.querySelectorAll('input[name="new_password"]').forEach((el) => {
            el.value = '';
            el.type = 'password';
        });
    }

    document.addEventListener('click', (event) => {
        const opener = event.target.closest('[data-open]');
        if (opener) {
            const dialog = byId(opener.dataset.open);
            if (!dialog) return;
            if (dialog.id === 'dlg-user') fillUserDialog(dialog, opener);
            dialog.showModal();
            return;
        }

        const closer = event.target.closest('[data-close]');
        if (closer) {
            const dialog = closer.closest('dialog');
            if (dialog) dialog.close();
            return;
        }

        // Click on the backdrop closes the dialog.
        if (event.target instanceof HTMLDialogElement) {
            const box = event.target.getBoundingClientRect();
            const inside = event.clientX >= box.left && event.clientX <= box.right
                        && event.clientY >= box.top && event.clientY <= box.bottom;
            if (!inside) event.target.close();
        }
    });

    /* ── Confirm before destructive actions ── */

    const confirmDialog = byId('dlg-confirm');
    const confirmText = byId('confirm-text');
    const confirmYes = byId('confirm-yes');
    let pendingForm = null;

    document.addEventListener('submit', (event) => {
        const form = event.target;
        if (!(form instanceof HTMLFormElement) || !form.dataset.confirm || !confirmDialog) return;
        if (form.dataset.confirmed === '1') return;

        event.preventDefault();
        pendingForm = form;
        confirmText.textContent = form.dataset.confirm;
        confirmYes.textContent = form.dataset.confirmLabel || 'Confirm';
        confirmDialog.showModal();
    });

    if (confirmYes) {
        confirmYes.addEventListener('click', () => {
            if (!pendingForm) return;
            pendingForm.dataset.confirmed = '1';
            confirmDialog.close();
            pendingForm.requestSubmit();
        });
        confirmDialog.addEventListener('close', () => {
            if (pendingForm && pendingForm.dataset.confirmed !== '1') pendingForm = null;
        });
    }

    /* ── Password generator ── */

    function generatePassword(length) {
        // No look-alike characters (0/O, 1/l/I); rejection sampling keeps the choice uniform.
        const alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789-_.+';
        const limit = 256 - (256 % alphabet.length);
        let out = '';
        while (out.length < length) {
            const bytes = crypto.getRandomValues(new Uint8Array(length * 2));
            for (const b of bytes) {
                if (b < limit && out.length < length) out += alphabet[b % alphabet.length];
            }
        }
        return out;
    }

    document.addEventListener('click', (event) => {
        const button = event.target.closest('[data-generate]');
        if (!button) return;
        const input = byId(button.dataset.generate);
        if (!input) return;
        input.type = 'text';
        input.value = generatePassword(24);
        input.focus();
        input.select();
    });

    /* ── Create room: encryption only applies to private rooms ── */

    const kind = byId('room-kind');
    const vis = byId('room-vis');
    const enc = document.querySelector('#dlg-room input[name="encrypted"]');
    function syncEncryption() {
        if (!kind || !vis || !enc) return;
        const possible = kind.value === 'room' && vis.value === 'private';
        enc.disabled = !possible;
        if (!possible) enc.checked = false;
    }
    if (kind && vis) {
        kind.addEventListener('change', syncEncryption);
        vis.addEventListener('change', syncEncryption);
    }
})();
