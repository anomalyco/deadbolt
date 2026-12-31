Deadbolt uses Inter and IBM Plex Mono from Rune's OpenCode theme. Their SIL Open Font Licenses are included here. The static faces are Latin and symbol subsets with new names. Other scripts use CoreText fallback.

The 17 static `.ttf` faces are committed build inputs: each role's weight, optical size and tracking are baked in, with a small outline expansion that keeps stroke weight at Retina scale (the Blood glyph atlas disables smoothing).

The development binary and local app bundle resolve these fonts relative to the executable. For standalone distribution include this directory in `Contents/Resources/Fonts`. Without the resources, the app uses system faces.