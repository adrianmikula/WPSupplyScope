/**
 * CodeMedic SupplyScope — Accessible viewport-aware hover/focus summary popup
 * for plugin-install.php security rating badges.
 *
 * Uses event delegation on document so AJAX-loaded search results and tab
 * switches work automatically without re-binding.
 */
(function () {
    'use strict';

    var activeTrigger = null;
    var activePopup = null;
    var hideTimer = null;
    var suppressFocusTrigger = null;
    var openedAt = 0;

    function getPopupForTrigger(trigger) {
        if (!trigger) {
            return null;
        }
        var id = trigger.getAttribute('aria-describedby');
        return id ? document.getElementById(id) : null;
    }

    function positionPopup(trigger, popup) {
        var rect = trigger.getBoundingClientRect();
        var margin = 8;

        // Temporarily show invisibly to measure actual dimensions
        popup.style.visibility = 'hidden';
        popup.hidden = false;

        var popRect = popup.getBoundingClientRect();
        var vw = window.innerWidth || document.documentElement.clientWidth;
        var vh = window.innerHeight || document.documentElement.clientHeight;

        var top = rect.bottom + margin;
        if (top + popRect.height > vh - margin) {
            var above = rect.top - popRect.height - margin;
            top = above >= margin ? above : Math.max(margin, vh - popRect.height - margin);
        }

        var left = rect.right - popRect.width;
        if (left < margin) {
            left = margin;
        }
        if (left + popRect.width > vw - margin) {
            left = Math.max(margin, vw - popRect.width - margin);
        }

        popup.style.top = Math.round(top) + 'px';
        popup.style.left = Math.round(left) + 'px';
        popup.style.visibility = 'visible';
    }

    function showPopup(trigger) {
        clearTimeout(hideTimer);
        var popup = getPopupForTrigger(trigger);
        if (!popup) {
            return;
        }

        if (activePopup && activePopup !== popup) {
            hidePopupImmediate();
        }

        activeTrigger = trigger;
        activePopup = popup;
        openedAt = Date.now();
        trigger.setAttribute('aria-expanded', 'true');
        positionPopup(trigger, popup);
    }

    function hidePopupImmediate() {
        clearTimeout(hideTimer);
        if (activePopup) {
            activePopup.hidden = true;
            activePopup.style.visibility = '';
        }
        if (activeTrigger) {
            activeTrigger.setAttribute('aria-expanded', 'false');
        }
        activeTrigger = null;
        activePopup = null;
    }

    function scheduleHide() {
        clearTimeout(hideTimer);
        hideTimer = setTimeout(hidePopupImmediate, 120);
    }

    function findBadgeTrigger(target) {
        if (!target || typeof target.closest !== 'function') {
            return null;
        }
        return target.closest('.cmss-rating-badge');
    }

    document.addEventListener('mouseover', function (e) {
        var trigger = findBadgeTrigger(e.target);
        if (trigger) {
            showPopup(trigger);
            return;
        }
        if (activePopup && e.target && activePopup.contains(e.target)) {
            clearTimeout(hideTimer);
        }
    });

    document.addEventListener('mouseout', function (e) {
        var trigger = findBadgeTrigger(e.target);
        var inPopup = activePopup && e.target && activePopup.contains(e.target);
        if (!trigger && !inPopup) {
            return;
        }
        var related = e.relatedTarget;
        if (related && ((activePopup && activePopup.contains(related)) || (activeTrigger && activeTrigger.contains(related)))) {
            return;
        }
        scheduleHide();
    });

    document.addEventListener('focusin', function (e) {
        var trigger = findBadgeTrigger(e.target);
        if (trigger) {
            if (suppressFocusTrigger === trigger) {
                suppressFocusTrigger = null;
                return;
            }
            showPopup(trigger);
        }
    });

    document.addEventListener('focusout', function (e) {
        var trigger = findBadgeTrigger(e.target);
        if (trigger) {
            scheduleHide();
        }
    });

    document.addEventListener('click', function (e) {
        var trigger = findBadgeTrigger(e.target);
        if (trigger) {
            e.preventDefault();
            if (activeTrigger === trigger && activePopup && !activePopup.hidden) {
                if (Date.now() - openedAt > 300) {
                    hidePopupImmediate();
                }
            } else {
                showPopup(trigger);
            }
            return;
        }
        if (activePopup && e.target && !activePopup.contains(e.target)) {
            hidePopupImmediate();
        }
    });

    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && activePopup) {
            var prev = activeTrigger;
            var wasInside = activePopup.contains(document.activeElement);
            hidePopupImmediate();
            if (wasInside && prev && typeof prev.focus === 'function') {
                suppressFocusTrigger = prev;
                prev.focus();
            }
        }
    });

    window.addEventListener('scroll', hidePopupImmediate, { passive: true });
    window.addEventListener('resize', function () {
        if (activeTrigger && activePopup && !activePopup.hidden) {
            positionPopup(activeTrigger, activePopup);
        }
    });
})();
