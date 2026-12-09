# R8 is disabled for release (isMinifyEnabled = false): UniFFI/JNA reflection and
# native callback bridges must never be stripped. Kept for future opt-in hardening.
-keep class com.sun.jna.** { *; }
-keep class uniffi.deadbolt_mobile.** { *; }
-dontwarn java.awt.**
