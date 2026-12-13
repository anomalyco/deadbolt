package com.anomaly.deadbolt.autofill

/**
 * Intent contract between [DeadboltAutofillService] and the app's auth activity.
 *
 * The service only knows these strings, never the activity class, so the
 * autofill package stays independent of ui/ and the activity can live there.
 */
const val ACTION_AUTOFILL_AUTH = "com.anomaly.deadbolt.action.AUTOFILL_AUTH"

/** The web origin's host, already normalized (see AutofillHeuristics). */
const val EXTRA_WEB_DOMAIN = "web_domain"

/** The requesting app's package name, when the form is native. */
const val EXTRA_PACKAGE_NAME = "package_name"

/** AutofillId of the username field, or absent. */
const val EXTRA_USERNAME_ID = "username_id"

/** AutofillId of the password field, or absent. */
const val EXTRA_PASSWORD_ID = "password_id"

/** AutofillId of the one-time-code field, or absent. */
const val EXTRA_OTP_ID = "otp_id"
