package org.multipaz.doctypes.localization

import org.multipaz.doctypes.generated.GeneratedTranslations
import org.multipaz.util.currentLocale

/**
 * Provides runtime access to localized strings generated from JSON translation resources.
 *
 * The lookup falls back to English (`en`) and finally to the key itself when no translation is found.
 */
object LocalizedStrings {
    /**
     * Returns the normalized current platform locale used for translation lookup.
     *
     * @return the normalized current platform locale identifier.
     */
    fun getCurrentLocale(): String = normalizeLocale(currentLocale)

    /**
     * Returns all available locales for which translations are bundled.
     *
     * @return list of available locale identifiers.
     */
    fun getAllLocales(): List<String> = GeneratedTranslations.allLanguages

    /**
     * Returns a localized value for [key] using the current platform locale.
     *
     * @param key translation key to look up.
     * @return localized string for [key], falling back to English or [key] if missing.
     */
    fun getString(key: String): String {
        val locale = getCurrentLocale()
        return getString(key, locale)
    }

    /**
     * Returns a localized value for [key] using the provided [locale].
     *
     * @param key translation key to look up.
     * @param locale locale identifier used to select translations.
     * @return localized string for [key] in [locale], falling back to English or [key] if missing.
     */
    fun getString(key: String, locale: String): String {
        val normalizedLocale = normalizeLocale(locale)
        val translations = GeneratedTranslations.getMapForLocale(normalizedLocale)
        val result = translations[key] ?: GeneratedTranslations.getMapForLocale("en")[key] ?: key
        return result
    }

    /**
     * Returns a localized value for [key] using [locale], replacing placeholders in the form
     * `{placeholder}` with values from [placeholders].
     *
     * @param key translation key to look up.
     * @param locale locale identifier used to select translations.
     * @param placeholders mapping from placeholder names to replacement values.
     * @return localized string for [key] in [locale] with placeholders substituted.
     */
    fun getString(key: String, locale: String, placeholders: Map<String, String>): String {
        val template = getString(key, locale)
        return placeholders.entries.fold(template) { acc, (placeholder, value) ->
            acc.replace("{$placeholder}", value)
        }
    }

    private fun normalizeLocale(locale: String): String {
        return when (locale.substringBefore("-").substringBefore("_")) {
            "zh" -> "zh-rCN"
            else -> locale
        }
    }
}
