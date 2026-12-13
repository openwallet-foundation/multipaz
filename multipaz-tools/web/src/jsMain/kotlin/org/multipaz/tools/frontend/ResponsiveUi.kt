package org.multipaz.tools.frontend

import csstype.PropertiesBuilder
import kotlinx.browser.window
import org.w3c.dom.events.Event
import react.useEffectWithCleanup
import react.useState

/** Viewport width threshold (in CSS pixels) for compact phone-specific layout adjustments. */
internal const val COMPACT_PHONE_BREAKPOINT_PX = 640

/** Viewport width threshold (in CSS pixels) below which two-column layouts stack vertically. */
internal const val STACKED_LAYOUT_BREAKPOINT_PX = 900

/**
 * Returns `true` if the current browser viewport matches `(max-width: [maxWidthPx]px)`.
 *
 * Falls back to checking [window.innerWidth] if `window.matchMedia` is unavailable.
 */
internal fun isCompactViewportNow(maxWidthPx: Int = COMPACT_PHONE_BREAKPOINT_PX): Boolean {
    val win = window.asDynamic()
    if (jsTypeOf(win.matchMedia) == "function") {
        val mql = win.matchMedia("(max-width: ${maxWidthPx}px)")
        if (mql != null && mql != undefined) {
            return (mql.matches as? Boolean) == true
        }
    }
    return window.innerWidth <= maxWidthPx
}

/**
 * React hook that tracks whether the viewport matches `(max-width: [maxWidthPx]px)`, updating
 * on media query changes and window resize events.
 */
internal fun useIsCompactViewport(maxWidthPx: Int = COMPACT_PHONE_BREAKPOINT_PX): Boolean {
    var isCompact by useState { isCompactViewportNow(maxWidthPx) }

    useEffectWithCleanup(maxWidthPx) {
        isCompact = isCompactViewportNow(maxWidthPx)
        val win = window.asDynamic()
        val mql = if (jsTypeOf(win.matchMedia) == "function") {
            win.matchMedia("(max-width: ${maxWidthPx}px)")
        } else {
            null
        }
        val onMediaChange: (dynamic) -> Unit = { ev ->
            val matched = ev?.matches as? Boolean
            isCompact = matched ?: isCompactViewportNow(maxWidthPx)
        }
        val onResize: (Event) -> Unit = {
            isCompact = isCompactViewportNow(maxWidthPx)
        }

        var addedEventListener = false
        var addedLegacyListener = false
        if (mql != null && mql != undefined) {
            if (jsTypeOf(mql.addEventListener) == "function") {
                mql.addEventListener("change", onMediaChange)
                addedEventListener = true
            } else if (jsTypeOf(mql.addListener) == "function") {
                mql.addListener(onMediaChange)
                addedLegacyListener = true
            }
        }
        window.addEventListener("resize", onResize)

        onCleanup {
            window.removeEventListener("resize", onResize)
            if (mql != null && mql != undefined) {
                if (addedEventListener && jsTypeOf(mql.removeEventListener) == "function") {
                    mql.removeEventListener("change", onMediaChange)
                } else if (addedLegacyListener && jsTypeOf(mql.removeListener) == "function") {
                    mql.removeListener(onMediaChange)
                }
            }
        }
    }

    return isCompact
}

/**
 * Adds a nested `@media (max-width: [maxWidthPx]px)` CSS rule block inside an Emotion `css { ... }`
 * block without overwriting `className`.
 */
internal inline fun PropertiesBuilder.onMaxWidth(
    maxWidthPx: Int,
    block: PropertiesBuilder.() -> Unit,
) {
    val key = "@media (max-width: ${maxWidthPx}px)"
    val existing = asDynamic()[key]
    val target = if (existing != null && existing != undefined && jsTypeOf(existing) == "object") {
        existing.unsafeCast<PropertiesBuilder>()
    } else {
        js("({})").unsafeCast<PropertiesBuilder>().also {
            asDynamic()[key] = it
        }
    }
    target.block()
}

/**
 * Sets `max-height` using dynamic viewport units (`dvh`) with a `vh` fallback for older browsers.
 */
internal fun PropertiesBuilder.maxHeightDvh(dvhPercent: Int) {
    asDynamic().maxHeight = arrayOf("${dvhPercent}vh", "${dvhPercent}dvh")
}
