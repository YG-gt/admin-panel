// paranoia.matrix admin — dialogs, confirmations, password generator.
// Loaded from 'self' only; the CSP forbids inline scripts and event handlers.
(function () {
    'use strict';

    const byId = (id) => document.getElementById(id);

    /* Custom selects: native form values and no-JS fallback, keyboard + search. */
    const selectControls = new Map();
    let openControl = null;
    let selectSequence = 0;
    document.querySelectorAll('select:not([multiple])').forEach((select) => {
        const wrapper = document.createElement('div');
        wrapper.className = 'custom-select';
        select.before(wrapper);
        wrapper.append(select);
        const trigger = document.createElement('button');
        trigger.type = 'button';
        trigger.className = 'select-trigger';
        trigger.setAttribute('role', 'combobox');
        trigger.setAttribute('aria-haspopup', 'listbox');
        trigger.setAttribute('aria-expanded', 'false');
        const text = document.createElement('span');
        const chevron = document.createElement('span');
        chevron.className = 'select-chevron';
        chevron.textContent = '▾';
        chevron.setAttribute('aria-hidden', 'true');
        trigger.append(text, chevron);
        const popup = document.createElement('div');
        popup.className = 'select-popup';
        popup.hidden = true;
        const hasPopover = typeof popup.showPopover === 'function';
        if (hasPopover) popup.setAttribute('popover', 'manual');
        const list = document.createElement('div');
        list.className = 'select-options';
        list.id = 'select-list-' + (++selectSequence);
        list.setAttribute('role', 'listbox');
        trigger.setAttribute('aria-controls', list.id);
        const label = select.getAttribute('aria-label') || (select.labels?.[0]?.textContent.trim()) || 'Choose an option';
        trigger.setAttribute('aria-label', label);
        list.setAttribute('aria-label', label);
        const search = document.createElement('input');
        search.type = 'search'; search.className = 'select-search';
        search.placeholder = 'Search options';
        search.setAttribute('aria-label', 'Search ' + label);
        popup.append(search, list);
        wrapper.append(trigger, popup);
        select.tabIndex = -1;
        select.setAttribute('aria-hidden', 'true');
        wrapper.classList.add('is-enhanced');
        if (select.id) {
            trigger.id = select.id + '-trigger';
            Array.from(select.labels || []).forEach((labelElement) => labelElement.htmlFor = trigger.id);
        }
        let options = [];
        let focused = -1;
        let typeahead = '';
        let typedAt = 0;
        function visible() { return options.filter((el) => !el.hidden && el.getAttribute('aria-disabled') !== 'true'); }
        function focusOption(index) {
            const items = visible();
            if (!items.length) { focused = -1; trigger.removeAttribute('aria-activedescendant'); return; }
            focused = (index + items.length) % items.length;
            options.forEach((el) => el.classList.remove('is-focused'));
            items[focused].classList.add('is-focused');
            trigger.setAttribute('aria-activedescendant', items[focused].id);
            items[focused].scrollIntoView({ block: 'nearest' });
        }
        function sync() {
            text.textContent = select.selectedOptions[0]?.textContent || 'Choose';
            trigger.disabled = select.disabled;
            options.forEach((el) => el.setAttribute('aria-selected', String(Number(el.dataset.index) === select.selectedIndex)));
        }
        function close(returnFocus = false) {
            if (hasPopover && popup.matches(':popover-open')) popup.hidePopover();
            popup.hidden = true;
            trigger.setAttribute('aria-expanded', 'false');
            trigger.removeAttribute('aria-activedescendant');
            if (openControl === control) openControl = null;
            if (returnFocus) trigger.focus();
        }
        function choose(el) {
            if (!el || el.getAttribute('aria-disabled') === 'true') return;
            select.selectedIndex = Number(el.dataset.index);
            select.dispatchEvent(new Event('change', { bubbles: true }));
            close(true);
        }
        function position() {
            const box = trigger.getBoundingClientRect();
            const height = Math.min(300, popup.scrollHeight || 300);
            popup.style.width = Math.max(150, box.width) + 'px';
            popup.style.left = Math.max(8, Math.min(box.left, window.innerWidth - Math.max(150, box.width) - 8)) + 'px';
            popup.style.top = Math.max(8, box.bottom + height + 6 > window.innerHeight && box.top > height ? box.top - height - 5 : Math.min(box.bottom + 5, window.innerHeight - height - 8)) + 'px';
        }
        function open() {
            if (select.disabled) return;
            if (openControl && openControl !== control) openControl.close();
            search.value = '';
            search.hidden = select.options.length < 9;
            list.replaceChildren(); options = [];
            Array.from(select.options).forEach((option, index) => {
                const el = document.createElement('div');
                el.className = 'select-option'; el.id = list.id + '-' + index;
                el.setAttribute('role', 'option'); el.dataset.index = index;
                el.textContent = option.textContent;
                el.setAttribute('aria-disabled', String(option.disabled));
                el.addEventListener('click', () => choose(el));
                list.append(el); options.push(el);
            });
            sync();
            popup.hidden = false;
            if (hasPopover) popup.showPopover();
            trigger.setAttribute('aria-expanded', 'true');
            openControl = control;
            position();
            focusOption(Math.max(0, visible().findIndex((el) => Number(el.dataset.index) === select.selectedIndex)));
            if (!search.hidden) search.focus();
        }
        const control = { close, open, sync, wrapper };
        selectControls.set(select, control);
        trigger.addEventListener('click', () => openControl === control ? close() : open());
        select.addEventListener('change', sync);
        select.addEventListener('invalid', (event) => { event.preventDefault(); trigger.focus(); open(); });
        new MutationObserver(sync).observe(select, { attributes: true, attributeFilter: ['disabled'] });
        search.addEventListener('input', () => {
            const query = search.value.toLocaleLowerCase();
            options.forEach((el) => el.hidden = !el.textContent.toLocaleLowerCase().includes(query));
            focusOption(0);
        });
        wrapper.addEventListener('keydown', (event) => {
            const isOpen = openControl === control;
            if (event.key === 'Escape' && isOpen) { event.preventDefault(); event.stopPropagation(); close(true); }
            else if (event.key === 'Tab') close();
            else if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) {
                event.preventDefault();
                if (!isOpen) { open(); return; }
                focusOption(event.key === 'Home' ? 0 : event.key === 'End' ? visible().length - 1 : focused + (event.key === 'ArrowDown' ? 1 : -1));
            } else if (isOpen && (event.key === 'Enter' || (event.key === ' ' && event.target !== search))) {
                event.preventDefault(); choose(visible()[focused]);
            } else if (isOpen && event.target !== search && event.key.length === 1 && !event.ctrlKey && !event.metaKey) {
                event.preventDefault();
                typeahead = Date.now() - typedAt > 700 ? event.key : typeahead + event.key;
                typedAt = Date.now();
                const index = visible().findIndex((el) => el.textContent.toLocaleLowerCase().startsWith(typeahead.toLocaleLowerCase()));
                if (index >= 0) focusOption(index);
            }
        });
        sync();
    });
    document.addEventListener('pointerdown', (event) => {
        if (openControl && !openControl.wrapper.contains(event.target)) openControl.close();
    });
    window.addEventListener('resize', () => openControl?.close());
    document.addEventListener('scroll', (event) => {
        if (openControl && !openControl.wrapper.contains(event.target)) openControl.close();
    }, true);
    document.querySelectorAll('dialog').forEach((dialog) => dialog.addEventListener('close', () => openControl?.close()));
    document.querySelectorAll('form').forEach((form) => form.addEventListener('reset', () => {
        setTimeout(() => form.querySelectorAll('select').forEach((select) => selectControls.get(select)?.sync()), 0);
    }));

    /* ── Open / close dialogs ── */

    function fillUserDialog(dialog, trigger) {
        const data = trigger.dataset;
        const flags = (data.flags || '').split(' ');

        dialog.querySelectorAll('[data-fill-text]').forEach((el) => {
            el.textContent = data[el.dataset.fillText] || '';
        });
        dialog.querySelectorAll('[data-fill-value]').forEach((el) => {
            el.value = data[el.dataset.fillValue] || '';
            if (el instanceof HTMLSelectElement) el.dispatchEvent(new Event('change', { bubbles: true }));
        });
        dialog.querySelectorAll('[data-when]').forEach((el) => {
            const needed = el.dataset.when.split(' ');
            el.hidden = !needed.every((flag) => flags.includes(flag));
        });
        dialog.querySelectorAll('[data-clear]').forEach((el) => el.value = '');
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
