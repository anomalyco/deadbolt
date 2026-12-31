package com.anomaly.deadbolt.autofill

/** Which saved logins belong to the form AutoFill was asked about. Free of Android so it's unit tested. */
object AutofillSites {
    /**
     * True when one of [urls] is [webDomain] or a parent of it (`github.com`
     * for `gist.github.com`), or, for a native app, names its package
     * (`androidapp://com.example` or the bare package).
     */
    fun matches(urls: List<String>, webDomain: String?, packageName: String?): Boolean {
        val domain = webDomain?.trim()?.lowercase()?.removePrefix("www.")?.takeIf { it.isNotEmpty() }
        val pkg = packageName?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        return urls.any { raw ->
            val url = raw.trim().lowercase()
            if (pkg != null && (url == pkg || url == "androidapp://$pkg")) return@any true
            val host = hostOf(url)?.removePrefix("www.") ?: return@any false
            domain != null && (domain == host || domain.endsWith(".$host"))
        }
    }

    private fun hostOf(url: String): String? {
        var value = url
        val scheme = value.indexOf("://")
        if (scheme >= 0) value = value.substring(scheme + 3)
        value = value.substringBefore('/').substringBefore('?').substringBefore('#')
        value = value.substringAfterLast('@').substringBefore(':')
        return value.takeIf { it.contains('.') }
    }
}
