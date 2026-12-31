# R8 is disabled for release (isMinifyEnabled = false): JNA reflection over the core
# binding must never be stripped. Kept for future opt-in hardening.
-keep class com.sun.jna.** { *; }
-keep class com.anomaly.deadbolt.core.Core$Lib { *; }
-dontwarn java.awt.**
