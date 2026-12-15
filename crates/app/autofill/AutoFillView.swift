// Native AppKit UI for `DeadboltAutoFill.appex`: connecting, onboarding redirect,
// Touch ID + passphrase unlock, and searchable credential picker.
// Supports offscreen `NSBitmapImageRep` rendering for headless verification.

import AppKit
import Foundation

@MainActor
private enum Palette {
    /// Deadbolt.icon's smoked obsidian fill, top to bottom.
    static let obsidianTop = NSColor(srgbRed: 0.1686, green: 0.1725, blue: 0.1922, alpha: 1.0)
    static let obsidianBottom = NSColor(srgbRed: 0.0431, green: 0.0471, blue: 0.0549, alpha: 1.0)
    static let sheetBackground = NSColor.windowBackgroundColor
    static let cardFill = NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(calibratedWhite: 1.0, alpha: 0.045)
            : NSColor(calibratedWhite: 0.0, alpha: 0.035)
    }
    static let selectedRowFill = NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(srgbRed: 0.94, green: 0.18, blue: 0.16, alpha: 0.22)
            : NSColor(srgbRed: 0.88, green: 0.16, blue: 0.14, alpha: 0.14)
    }
    static let selectedRowBorder = NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(srgbRed: 0.94, green: 0.18, blue: 0.16, alpha: 0.55)
            : NSColor(srgbRed: 0.86, green: 0.16, blue: 0.14, alpha: 0.45)
    }
    static let divider = NSColor.separatorColor
    static let warningFill = NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(srgbRed: 0.95, green: 0.68, blue: 0.18, alpha: 0.12)
            : NSColor(srgbRed: 0.85, green: 0.55, blue: 0.06, alpha: 0.10)
    }
    static let warningText = NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            ? NSColor(srgbRed: 0.96, green: 0.76, blue: 0.34, alpha: 1.0)
            : NSColor(srgbRed: 0.62, green: 0.38, blue: 0.02, alpha: 1.0)
    }
    static let errorText = NSColor.systemRed
}

/// Draws Deadbolt's app icon as a badge: Soft Flare (eyes 1.20x) in white on
/// smoked obsidian (`crates/app/assets/Deadbolt.icon`).
private final class KeyholeBadgeView: NSView {
    /// `Deadbolt.icon/Assets/mark.svg`: absolute M/L/C/Z path data on a 1024 canvas the tile fills.
    private static let mark = "M443.62 604.1C447.2 586.34 438.59 572.58 422.24 564.78C334.21 522.84 286.98 425.52 308.48 330.41C329.99 235.3 414.49 167.77 512 167.77C609.51 167.77 694.01 235.3 715.52 330.41C737.02 425.52 689.78 522.84 601.76 564.78C585.41 572.58 576.8 586.34 580.38 604.1L633.89 802.5C639.65 825.26 624.44 843.81 600.98 843.81H423.02C399.56 843.81 384.35 825.26 390.11 802.5L443.62 604.1ZM390.24 357.57H466.83C482.66 357.57 493.18 369.34 488.7 386.62C479.69 421.43 455.59 444.71 428.54 444.71C401.5 444.71 377.39 421.43 368.37 386.62C363.9 369.34 374.42 357.57 390.24 357.57ZM557.17 357.57H633.75C649.58 357.57 660.1 369.34 655.63 386.62C646.61 421.43 622.51 444.71 595.46 444.71C568.41 444.71 544.31 421.43 535.29 386.62C530.82 369.34 541.34 357.57 557.17 357.57Z"

    /// The mark in a y-up unit square, parsed once.
    private static let unitMark: NSBezierPath = {
        let p = NSBezierPath()
        p.windingRule = .evenOdd
        var numbers: [CGFloat] = []
        var command: Character = "M"
        func flush() {
            var points: [NSPoint] = []
            for i in stride(from: 0, to: numbers.count - 1, by: 2) {
                points.append(NSPoint(x: numbers[i] / 1024, y: 1 - numbers[i + 1] / 1024))
            }
            switch command {
            case "M": points.first.map { p.move(to: $0) }; points.dropFirst().forEach { p.line(to: $0) }
            case "L": points.forEach { p.line(to: $0) }
            case "C":
                for i in stride(from: 0, to: points.count - 2, by: 3) {
                    p.curve(to: points[i + 2], controlPoint1: points[i], controlPoint2: points[i + 1])
                }
            default: break
            }
            numbers = []
        }
        var number = ""
        for ch in mark + " " {
            if ch.isLetter || ch == " " {
                if let value = Double(number) { numbers.append(CGFloat(value)) }
                number = ""
                if ch.isLetter {
                    flush()
                    command = ch
                    if ch == "Z" { p.close() }
                }
            } else {
                number.append(ch)
            }
        }
        flush()
        return p
    }()

    override var intrinsicContentSize: NSSize {
        NSSize(width: 28, height: 28)
    }

    override func draw(_ dirtyRect: NSRect) {
        let rect = bounds.insetBy(dx: 0.5, dy: 0.5)
        let bg = NSBezierPath(roundedRect: rect, xRadius: 7, yRadius: 7)
        NSGradient(starting: Palette.obsidianTop, ending: Palette.obsidianBottom)?.draw(in: bg, angle: -90)
        NSColor(calibratedWhite: 1.0, alpha: 0.12).setStroke()
        bg.lineWidth = 1
        bg.stroke()

        // The icon's layer fills the tile, so the mark scales with the badge.
        let flare = Self.unitMark.copy() as! NSBezierPath
        var place = AffineTransform(scale: rect.width)
        place.append(AffineTransform(translationByX: rect.minX, byY: rect.minY))
        flare.transform(using: place)
        NSColor.white.setFill()
        flare.fill()
    }
}

private final class LoginRowView: NSView {
    var onSingleClick: (() -> Void)?
    var onDoubleClick: (() -> Void)?

    /// Selection is mutated in place so arrow keys never rebuild the list.
    var isSelected: Bool {
        didSet {
            guard isSelected != oldValue else { return }
            returnHint.isHidden = !isSelected
            needsDisplay = true
        }
    }

    private let returnHint = NSTextField(labelWithString: "⏎")

    init(login: SiteLogin, showVault: Bool, isSelected: Bool) {
        self.isSelected = isSelected
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false

        let titleField = NSTextField(labelWithString: login.title)
        titleField.font = .systemFont(ofSize: 13, weight: .medium)
        titleField.textColor = .labelColor
        titleField.lineBreakMode = .byTruncatingTail

        let subtitleField = NSTextField(labelWithString: login.subtitle)
        subtitleField.font = .systemFont(ofSize: 11.5, weight: .regular)
        subtitleField.textColor = .secondaryLabelColor
        subtitleField.lineBreakMode = .byTruncatingMiddle

        let textStack = NSStackView(views: [titleField, subtitleField])
        textStack.orientation = .vertical
        textStack.alignment = .leading
        textStack.spacing = 2
        textStack.translatesAutoresizingMaskIntoConstraints = false

        let spacer = NSView()
        spacer.setContentHuggingPriority(.init(1), for: .horizontal)
        spacer.setContentCompressionResistancePriority(.init(1), for: .horizontal)

        let rowStack = NSStackView(views: [textStack, spacer])
        rowStack.orientation = .horizontal
        rowStack.alignment = .centerY
        rowStack.spacing = 8
        rowStack.translatesAutoresizingMaskIntoConstraints = false

        if showVault {
            let badge = NSTextField(labelWithString: login.vault)
            badge.font = .systemFont(ofSize: 10.5, weight: .medium)
            badge.textColor = .secondaryLabelColor
            badge.setContentCompressionResistancePriority(.required, for: .horizontal)
            badge.setContentHuggingPriority(.required, for: .horizontal)
            rowStack.addArrangedSubview(badge)
        }

        returnHint.font = .monospacedSystemFont(ofSize: 11, weight: .medium)
        returnHint.textColor = .secondaryLabelColor
        returnHint.setContentHuggingPriority(.required, for: .horizontal)
        returnHint.isHidden = !isSelected
        rowStack.addArrangedSubview(returnHint)

        addSubview(rowStack)
        NSLayoutConstraint.activate([
            heightAnchor.constraint(equalToConstant: 48),
            rowStack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 12),
            rowStack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -12),
            rowStack.centerYAnchor.constraint(equalTo: centerYAnchor),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func draw(_ dirtyRect: NSRect) {
        let inset = bounds.insetBy(dx: 1, dy: 1)
        let path = NSBezierPath(roundedRect: inset, xRadius: 8, yRadius: 8)
        if isSelected {
            Palette.selectedRowFill.setFill()
            path.fill()
            Palette.selectedRowBorder.setStroke()
            path.lineWidth = 1
            path.stroke()
        } else {
            Palette.cardFill.setFill()
            path.fill()
        }
    }

    override func mouseDown(with event: NSEvent) {
        if event.clickCount >= 2 {
            onDoubleClick?()
        } else {
            onSingleClick?()
        }
    }
}

private final class FlippedDocumentView: NSView {
    override var isFlipped: Bool { true }
}

/// Warning tint has to follow the effective appearance, so the layer fill is
/// re-resolved whenever AppKit swaps appearance instead of being baked once.
private final class WarningBannerView: NSView {
    private let label: NSTextField

    init(message: String) {
        self.label = NSTextField(wrappingLabelWithString: message)
        super.init(frame: .zero)
        wantsLayer = true
        translatesAutoresizingMaskIntoConstraints = false
        layer?.cornerRadius = 6
        layer?.masksToBounds = true

        label.font = .systemFont(ofSize: 11, weight: .medium)
        label.textColor = Palette.warningText
        label.translatesAutoresizingMaskIntoConstraints = false
        addSubview(label)

        NSLayoutConstraint.activate([
            label.topAnchor.constraint(equalTo: topAnchor, constant: 6),
            label.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -6),
            label.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 10),
            label.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -10),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override var wantsUpdateLayer: Bool { true }

    override func updateLayer() {
        applyWarningFill()
    }

    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        applyWarningFill()
        let textColor = Palette.warningText
        effectiveAppearance.performAsCurrentDrawingAppearance {
            self.label.textColor = textColor
        }
        needsDisplay = true
    }

    private func applyWarningFill() {
        let fill = Palette.warningFill
        let targetLayer = layer
        effectiveAppearance.performAsCurrentDrawingAppearance {
            targetLayer?.backgroundColor = fill.cgColor
        }
    }
}

private struct FooterRow {
    let view: NSStackView
    let primary: NSButton
}

private struct LockedFooterRow {
    let view: NSStackView
    let touchId: NSButton
    let unlock: NSButton
}

@MainActor
public final class AutoFillRootView: NSView, NSSearchFieldDelegate, NSTextFieldDelegate {
    private let model: AutoFillControllerModel

    private let contextField = NSTextField(labelWithString: "")
    private let bodyContainer = NSView()
    private let passphraseField = NSSecureTextField()
    private let searchField = NSSearchField()
    private let listScrollView = NSScrollView()
    private let listStack = NSStackView()

    private var lastRenderedScreenTag: String = ""
    /// Tracks the locked screen's in-flight state so focus returns to the
    /// passphrase field once unlocking or Touch ID settles, not mid-attempt.
    private var lockedBusy = false

    // One persistent set of views per screen: rendering only swaps them when
    // the screen changes, so typing never destroys the focused field.
    private var statusTitleLabel: NSTextField?
    private var statusDetailLabel: NSTextField?
    private var statusPrimaryButton: NSButton?

    private var lockedTitleLabel: NSTextField?
    private var lockedSubtitleLabel: NSTextField?
    private var lockedErrorLabel: NSTextField?
    private var lockedTouchIdButton: NSButton?
    private var lockedUnlockButton: NSButton?

    private var pickerTopStack: NSStackView?
    private var pickerBanner: WarningBannerView?
    private var pickerErrorLabel: NSTextField?
    private var pickerPrimaryButton: NSButton?
    private var pickerEmptyLabel: NSTextField?
    private var pickerRows: [LoginRowView] = []
    private var pickerRowLogins: [SiteLogin] = []
    private var pickerRowShowVault = false

    public init(model: AutoFillControllerModel) {
        self.model = model
        super.init(frame: NSRect(x: 0, y: 0, width: 420, height: 340))
        wantsLayer = true
        passphraseField.delegate = self
        searchField.delegate = self
        configureShell()
        render(focusIfChanged: false)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    public var preferredSheetSize: NSSize {
        switch model.screen {
        case .picker:
            return NSSize(width: 420, height: 360)
        default:
            return NSSize(width: 420, height: 268)
        }
    }

    override public func draw(_ dirtyRect: NSRect) {
        Palette.sheetBackground.setFill()
        dirtyRect.fill()
    }

    override public func cancelOperation(_ sender: Any?) {
        clearSecrets()
        model.cancelByUser()
    }

    public func clearSecrets() {
        passphraseField.stringValue = ""
    }

    private func configureShell() {
        let badge = KeyholeBadgeView()
        badge.translatesAutoresizingMaskIntoConstraints = false

        let brandField = NSTextField(labelWithString: "Deadbolt")
        brandField.font = .systemFont(ofSize: 13.5, weight: .semibold)
        brandField.textColor = .labelColor

        contextField.font = .systemFont(ofSize: 12, weight: .regular)
        contextField.textColor = .secondaryLabelColor
        contextField.lineBreakMode = .byTruncatingMiddle
        contextField.alignment = .right

        // Fixed configuration lives here, not in the per-screen builders, so
        // screen transitions never stack duplicate constraints or re-add the
        // list document view.
        passphraseField.placeholderString = "Passphrase"
        passphraseField.font = .systemFont(ofSize: 13)
        passphraseField.bezelStyle = .roundedBezel
        passphraseField.translatesAutoresizingMaskIntoConstraints = false
        passphraseField.heightAnchor.constraint(equalToConstant: 28).isActive = true

        searchField.placeholderString = "Search logins"
        searchField.font = .systemFont(ofSize: 13)
        searchField.sendsSearchStringImmediately = true
        searchField.translatesAutoresizingMaskIntoConstraints = false

        configureLoginScrollList()

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

        let header = NSStackView(views: [badge, brandField, spacer, contextField])
        header.orientation = .horizontal
        header.alignment = .centerY
        header.spacing = 9
        header.translatesAutoresizingMaskIntoConstraints = false

        let divider = NSBox()
        divider.boxType = .separator
        divider.translatesAutoresizingMaskIntoConstraints = false

        bodyContainer.translatesAutoresizingMaskIntoConstraints = false

        addSubview(header)
        addSubview(divider)
        addSubview(bodyContainer)

        NSLayoutConstraint.activate([
            header.topAnchor.constraint(equalTo: topAnchor, constant: 14),
            header.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 18),
            header.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -18),
            header.heightAnchor.constraint(equalToConstant: 28),

            divider.topAnchor.constraint(equalTo: header.bottomAnchor, constant: 12),
            divider.leadingAnchor.constraint(equalTo: leadingAnchor),
            divider.trailingAnchor.constraint(equalTo: trailingAnchor),

            bodyContainer.topAnchor.constraint(equalTo: divider.bottomAnchor),
            bodyContainer.leadingAnchor.constraint(equalTo: leadingAnchor),
            bodyContainer.trailingAnchor.constraint(equalTo: trailingAnchor),
            bodyContainer.bottomAnchor.constraint(equalTo: bottomAnchor),
        ])
    }

    public func render(focusIfChanged: Bool = true) {
        contextField.stringValue = model.contextLabel
        let tag = screenTag(model.screen)
        let screenChanged = tag != lastRenderedScreenTag
        lastRenderedScreenTag = tag

        if screenChanged {
            clearBody()
        }

        switch model.screen {
        case let .connecting(message):
            if screenChanged {
                buildStatusScreen()
            }
            updateStatusScreen(
                title: message,
                detail: nil,
                primaryTitle: nil,
                primaryAction: nil
            )
        case .syncingConfiguration:
            if screenChanged {
                buildStatusScreen()
            }
            updateStatusScreen(
                title: "Updating AutoFill suggestions…",
                detail: nil,
                primaryTitle: nil,
                primaryAction: nil
            )
        case .notInitialized:
            if screenChanged {
                buildStatusScreen()
            }
            updateStatusScreen(
                title: "Deadbolt isn't set up yet",
                detail: "Open Deadbolt to create a vault or join an existing device.",
                primaryTitle: "Open Deadbolt",
                primaryAction: #selector(handleOpenDeadbolt)
            )
        case let .failed(message):
            if screenChanged {
                buildStatusScreen()
            }
            updateStatusScreen(
                title: "Can't reach Deadbolt",
                detail: message,
                primaryTitle: "Try Again",
                primaryAction: #selector(handleRetry)
            )
        case let .locked(touchIdReady, touchIdReset, unlocking, touchIdInFlight, error):
            if screenChanged {
                buildLockedScreen()
            }
            updateLockedScreen(
                touchIdReady: touchIdReady,
                touchIdReset: touchIdReset,
                unlocking: unlocking,
                touchIdInFlight: touchIdInFlight,
                error: error,
                shouldFocus: focusIfChanged && screenChanged,
                focusIfChanged: focusIfChanged
            )
        case .picker:
            if screenChanged {
                buildPickerScreen()
            }
            updatePickerScreen(shouldFocus: focusIfChanged && screenChanged)
        }
    }

    private func screenTag(_ screen: AutoFillControllerModel.Screen) -> String {
        switch screen {
        case .connecting:
            return "connecting"
        case .syncingConfiguration:
            return "syncing"
        case .notInitialized:
            return "notInitialized"
        case .failed:
            return "failed"
        case .locked:
            return "locked"
        case .picker:
            return "picker"
        }
    }

    private func clearBody() {
        clearSecrets()
        for subview in bodyContainer.subviews {
            subview.removeFromSuperview()
        }
        statusTitleLabel = nil
        statusDetailLabel = nil
        statusPrimaryButton = nil
        lockedTitleLabel = nil
        lockedSubtitleLabel = nil
        lockedErrorLabel = nil
        lockedTouchIdButton = nil
        lockedUnlockButton = nil
        pickerTopStack = nil
        pickerBanner = nil
        pickerErrorLabel = nil
        pickerPrimaryButton = nil
        pickerEmptyLabel = nil
        pickerRows = []
        pickerRowLogins = []
        pickerRowShowVault = false
        lockedBusy = false
        for view in listStack.arrangedSubviews {
            listStack.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
    }

    // MARK: - Status screen

    private func buildStatusScreen() {
        let titleLabel = NSTextField(labelWithString: "")
        titleLabel.font = .systemFont(ofSize: 14, weight: .semibold)
        titleLabel.textColor = .labelColor
        titleLabel.alignment = .center

        let detailLabel = NSTextField(wrappingLabelWithString: "")
        detailLabel.font = .systemFont(ofSize: 12, weight: .regular)
        detailLabel.textColor = .secondaryLabelColor
        detailLabel.alignment = .center
        detailLabel.maximumNumberOfLines = 3
        detailLabel.isHidden = true
        detailLabel.translatesAutoresizingMaskIntoConstraints = false
        detailLabel.widthAnchor.constraint(lessThanOrEqualToConstant: 330).isActive = true

        let stack = NSStackView(views: [titleLabel, detailLabel])
        stack.orientation = .vertical
        stack.alignment = .centerX
        stack.spacing = 8
        stack.translatesAutoresizingMaskIntoConstraints = false

        let footer = makeFooter()

        bodyContainer.addSubview(stack)
        bodyContainer.addSubview(footer.view)

        NSLayoutConstraint.activate([
            stack.centerXAnchor.constraint(equalTo: bodyContainer.centerXAnchor),
            stack.centerYAnchor.constraint(equalTo: bodyContainer.centerYAnchor, constant: -18),
            stack.leadingAnchor.constraint(greaterThanOrEqualTo: bodyContainer.leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(lessThanOrEqualTo: bodyContainer.trailingAnchor, constant: -24),

            footer.view.leadingAnchor.constraint(equalTo: bodyContainer.leadingAnchor, constant: 18),
            footer.view.trailingAnchor.constraint(equalTo: bodyContainer.trailingAnchor, constant: -18),
            footer.view.bottomAnchor.constraint(equalTo: bodyContainer.bottomAnchor, constant: -14),
        ])

        statusTitleLabel = titleLabel
        statusDetailLabel = detailLabel
        statusPrimaryButton = footer.primary
    }

    private func updateStatusScreen(
        title: String,
        detail: String?,
        primaryTitle: String?,
        primaryAction: Selector?
    ) {
        statusTitleLabel?.stringValue = title

        if let detailLabel = statusDetailLabel {
            let text = detail ?? ""
            detailLabel.stringValue = text
            detailLabel.isHidden = text.isEmpty
        }

        if let primary = statusPrimaryButton {
            let text = primaryTitle ?? ""
            primary.title = text
            primary.action = primaryAction
            primary.isHidden = text.isEmpty || primaryAction == nil
        }
    }

    // MARK: - Locked screen

    private func buildLockedScreen() {
        let titleLabel = NSTextField(labelWithString: "")
        titleLabel.font = .systemFont(ofSize: 14, weight: .semibold)
        titleLabel.textColor = .labelColor

        let subtitleLabel = NSTextField(wrappingLabelWithString: "")
        subtitleLabel.font = .systemFont(ofSize: 12, weight: .regular)
        subtitleLabel.textColor = .secondaryLabelColor

        let errorLabel = NSTextField(wrappingLabelWithString: "")
        errorLabel.font = .systemFont(ofSize: 11.5, weight: .medium)
        errorLabel.textColor = Palette.errorText
        errorLabel.isHidden = true
        errorLabel.translatesAutoresizingMaskIntoConstraints = false

        let formStack = NSStackView(views: [titleLabel, subtitleLabel, passphraseField, errorLabel])
        formStack.orientation = .vertical
        formStack.alignment = .leading
        formStack.spacing = 10
        formStack.translatesAutoresizingMaskIntoConstraints = false

        NSLayoutConstraint.activate([
            passphraseField.widthAnchor.constraint(equalTo: formStack.widthAnchor),
            errorLabel.widthAnchor.constraint(equalTo: formStack.widthAnchor),
        ])

        let footer = makeLockedFooter()

        bodyContainer.addSubview(formStack)
        bodyContainer.addSubview(footer.view)

        NSLayoutConstraint.activate([
            formStack.topAnchor.constraint(equalTo: bodyContainer.topAnchor, constant: 20),
            formStack.leadingAnchor.constraint(equalTo: bodyContainer.leadingAnchor, constant: 20),
            formStack.trailingAnchor.constraint(equalTo: bodyContainer.trailingAnchor, constant: -20),

            footer.view.leadingAnchor.constraint(equalTo: bodyContainer.leadingAnchor, constant: 18),
            footer.view.trailingAnchor.constraint(equalTo: bodyContainer.trailingAnchor, constant: -18),
            footer.view.bottomAnchor.constraint(equalTo: bodyContainer.bottomAnchor, constant: -14),
        ])

        lockedTitleLabel = titleLabel
        lockedSubtitleLabel = subtitleLabel
        lockedErrorLabel = errorLabel
        lockedTouchIdButton = footer.touchId
        lockedUnlockButton = footer.unlock
    }

    private func updateLockedScreen(
        touchIdReady: Bool,
        touchIdReset: Bool,
        unlocking: Bool,
        touchIdInFlight: Bool,
        error: String?,
        shouldFocus: Bool,
        focusIfChanged: Bool
    ) {
        let title = touchIdInFlight ? "Touch ID to unlock Deadbolt" : "Deadbolt is locked"
        let subtitle: String = {
            if touchIdReset {
                return "Touch ID changed on this Mac. Enter your passphrase to unlock."
            }
            if touchIdInFlight {
                return "Touch the sensor, or enter your passphrase below."
            }
            return "Enter your passphrase to unlock and fill."
        }()

        lockedTitleLabel?.stringValue = title
        lockedSubtitleLabel?.stringValue = subtitle
        passphraseField.isEnabled = !unlocking

        if let errorLabel = lockedErrorLabel {
            let text = error ?? ""
            errorLabel.stringValue = text
            errorLabel.isHidden = text.isEmpty
        }

        if let touchButton = lockedTouchIdButton {
            touchButton.title = touchIdInFlight ? "Touch ID…" : "Use Touch ID"
            touchButton.isHidden = !touchIdReady
            touchButton.isEnabled = !unlocking && !touchIdInFlight
        }
        if let unlockButton = lockedUnlockButton {
            unlockButton.title = unlocking ? "Unlocking…" : "Unlock"
            unlockButton.isEnabled = !unlocking
        }

        let busy = unlocking || touchIdInFlight
        let becameIdle = lockedBusy && !busy
        lockedBusy = busy

        if (shouldFocus || (focusIfChanged && becameIdle)), !busy {
            window?.makeFirstResponder(passphraseField)
        }
    }

    // MARK: - Picker screen

    private func buildPickerScreen() {
        let errorLabel = NSTextField(wrappingLabelWithString: "")
        errorLabel.font = .systemFont(ofSize: 11.5, weight: .medium)
        errorLabel.textColor = Palette.errorText
        errorLabel.isHidden = true
        errorLabel.translatesAutoresizingMaskIntoConstraints = false

        let topStack = NSStackView(views: [searchField, errorLabel])
        topStack.orientation = .vertical
        topStack.alignment = .leading
        topStack.spacing = 8
        topStack.translatesAutoresizingMaskIntoConstraints = false

        let footer = makeFooter()
        footer.primary.action = #selector(handleFillSelected)
        footer.primary.isHidden = false

        let emptyLabel = NSTextField(wrappingLabelWithString: "")
        emptyLabel.font = .systemFont(ofSize: 12.5, weight: .regular)
        emptyLabel.textColor = .secondaryLabelColor
        emptyLabel.alignment = .center
        emptyLabel.isHidden = true
        emptyLabel.translatesAutoresizingMaskIntoConstraints = false

        bodyContainer.addSubview(topStack)
        bodyContainer.addSubview(footer.view)
        bodyContainer.addSubview(emptyLabel)
        bodyContainer.addSubview(listScrollView)

        NSLayoutConstraint.activate([
            searchField.widthAnchor.constraint(equalTo: topStack.widthAnchor),
            errorLabel.widthAnchor.constraint(equalTo: topStack.widthAnchor),

            topStack.topAnchor.constraint(equalTo: bodyContainer.topAnchor, constant: 14),
            topStack.leadingAnchor.constraint(equalTo: bodyContainer.leadingAnchor, constant: 18),
            topStack.trailingAnchor.constraint(equalTo: bodyContainer.trailingAnchor, constant: -18),

            footer.view.leadingAnchor.constraint(equalTo: bodyContainer.leadingAnchor, constant: 18),
            footer.view.trailingAnchor.constraint(equalTo: bodyContainer.trailingAnchor, constant: -18),
            footer.view.bottomAnchor.constraint(equalTo: bodyContainer.bottomAnchor, constant: -14),

            listScrollView.topAnchor.constraint(equalTo: topStack.bottomAnchor, constant: 10),
            listScrollView.leadingAnchor.constraint(equalTo: bodyContainer.leadingAnchor, constant: 18),
            listScrollView.trailingAnchor.constraint(equalTo: bodyContainer.trailingAnchor, constant: -18),
            listScrollView.bottomAnchor.constraint(equalTo: footer.view.topAnchor, constant: -10),

            emptyLabel.centerXAnchor.constraint(equalTo: bodyContainer.centerXAnchor),
            emptyLabel.centerYAnchor.constraint(equalTo: bodyContainer.centerYAnchor, constant: 6),
            emptyLabel.leadingAnchor.constraint(greaterThanOrEqualTo: bodyContainer.leadingAnchor, constant: 24),
            emptyLabel.trailingAnchor.constraint(lessThanOrEqualTo: bodyContainer.trailingAnchor, constant: -24),
        ])

        pickerTopStack = topStack
        pickerErrorLabel = errorLabel
        pickerPrimaryButton = footer.primary
        pickerEmptyLabel = emptyLabel
    }

    private func updatePickerScreen(shouldFocus: Bool) {
        if searchField.stringValue != model.searchQuery {
            searchField.stringValue = model.searchQuery
        }

        if let topStack = pickerTopStack {
            if model.unassociated, pickerBanner == nil {
                let banner = WarningBannerView(
                    message: "Unverified app. Pick a login only if you trust this window."
                )
                topStack.insertArrangedSubview(banner, at: 1)
                banner.widthAnchor.constraint(equalTo: topStack.widthAnchor).isActive = true
                pickerBanner = banner
            } else if !model.unassociated, let banner = pickerBanner {
                topStack.removeArrangedSubview(banner)
                banner.removeFromSuperview()
                pickerBanner = nil
            }
        }

        if let errorLabel = pickerErrorLabel {
            let text = model.pickerError ?? ""
            errorLabel.stringValue = text
            errorLabel.isHidden = text.isEmpty
        }

        if let primary = pickerPrimaryButton {
            primary.title = model.filling ? "Filling…" : model.forOTP ? "Fill code" : model.selectedIsPasskey ? "Use passkey" : "Fill password"
            primary.isEnabled = !model.filling && model.selectedLogin != nil
            // makeFooter starts hidden for status screens; the picker's
            // "Fill Password" action and its Return key equivalent must show.
            primary.isHidden = false
        }

        updatePickerRows()
        updatePickerEmptyState()

        if shouldFocus {
            window?.makeFirstResponder(searchField)
        }
    }

    private func updatePickerRows() {
        let showVault = model.hasMultipleVaults
        let logins = model.filteredLogins
        if logins != pickerRowLogins || showVault != pickerRowShowVault {
            for view in listStack.arrangedSubviews {
                listStack.removeArrangedSubview(view)
                view.removeFromSuperview()
            }
            pickerRows = logins.indices.map { idx in
                let row = LoginRowView(
                    login: logins[idx],
                    showVault: showVault,
                    isSelected: idx == model.selectedIndex
                )
                row.onSingleClick = { [weak self] in
                    self?.model.selectRow(idx)
                }
                row.onDoubleClick = { [weak self] in
                    self?.model.fillRow(idx)
                }
                listStack.addArrangedSubview(row)
                row.widthAnchor.constraint(equalTo: listStack.widthAnchor).isActive = true
                return row
            }
            pickerRowLogins = logins
            pickerRowShowVault = showVault
        } else {
            for (idx, row) in pickerRows.enumerated() {
                row.isSelected = idx == model.selectedIndex
            }
        }

        guard model.selectedIndex >= 0, model.selectedIndex < pickerRows.count else { return }
        let selectedRow = pickerRows[model.selectedIndex]
        layoutSubtreeIfNeeded()
        selectedRow.scrollToVisible(selectedRow.bounds)
    }

    private func updatePickerEmptyState() {
        let isEmpty = model.filteredLogins.isEmpty
        listScrollView.isHidden = isEmpty
        guard let emptyLabel = pickerEmptyLabel else { return }
        emptyLabel.isHidden = !isEmpty
        guard isEmpty else { return }
        emptyLabel.stringValue = model.allLogins.isEmpty
            ? "No saved logins match \(model.contextLabel)."
            : "No logins match \"\(model.searchQuery)\"."
    }

    private func configureLoginScrollList() {
        listStack.orientation = .vertical
        listStack.alignment = .leading
        listStack.spacing = 6
        listStack.translatesAutoresizingMaskIntoConstraints = false

        let docView = FlippedDocumentView()
        docView.translatesAutoresizingMaskIntoConstraints = false
        docView.addSubview(listStack)

        listScrollView.drawsBackground = false
        listScrollView.hasVerticalScroller = true
        listScrollView.autohidesScrollers = true
        listScrollView.borderType = .noBorder
        listScrollView.translatesAutoresizingMaskIntoConstraints = false
        listScrollView.documentView = docView

        if let clipView = listScrollView.contentView as NSClipView? {
            NSLayoutConstraint.activate([
                docView.topAnchor.constraint(equalTo: clipView.topAnchor),
                docView.leadingAnchor.constraint(equalTo: clipView.leadingAnchor),
                docView.trailingAnchor.constraint(equalTo: clipView.trailingAnchor),

                listStack.topAnchor.constraint(equalTo: docView.topAnchor),
                listStack.leadingAnchor.constraint(equalTo: docView.leadingAnchor),
                listStack.trailingAnchor.constraint(equalTo: docView.trailingAnchor),
                listStack.bottomAnchor.constraint(equalTo: docView.bottomAnchor),
            ])
        }
    }

    private func makeFooter() -> FooterRow {
        let cancelBtn = NSButton(title: "Cancel", target: self, action: #selector(handleCancel))
        cancelBtn.bezelStyle = .rounded
        cancelBtn.keyEquivalent = "\u{1b}"

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

        let primary = NSButton(title: "", target: self, action: nil)
        primary.bezelStyle = .rounded
        primary.keyEquivalent = "\r"
        primary.isHidden = true

        let row = NSStackView(views: [cancelBtn, spacer, primary])
        row.orientation = .horizontal
        row.alignment = .centerY
        row.spacing = 8
        row.translatesAutoresizingMaskIntoConstraints = false
        return FooterRow(view: row, primary: primary)
    }

    private func makeLockedFooter() -> LockedFooterRow {
        let cancelBtn = NSButton(title: "Cancel", target: self, action: #selector(handleCancel))
        cancelBtn.bezelStyle = .rounded
        cancelBtn.keyEquivalent = "\u{1b}"

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)

        let touchBtn = NSButton(
            title: "Use Touch ID",
            target: self,
            action: #selector(handleTouchID)
        )
        touchBtn.bezelStyle = .rounded
        touchBtn.isHidden = true

        let unlockBtn = NSButton(
            title: "Unlock",
            target: self,
            action: #selector(handleSubmitUnlock)
        )
        unlockBtn.bezelStyle = .rounded
        unlockBtn.keyEquivalent = "\r"

        let row = NSStackView(views: [cancelBtn, spacer, touchBtn, unlockBtn])
        row.orientation = .horizontal
        row.alignment = .centerY
        row.spacing = 8
        row.translatesAutoresizingMaskIntoConstraints = false
        return LockedFooterRow(view: row, touchId: touchBtn, unlock: unlockBtn)
    }

    // MARK: - Controls & Keyboard

    public func controlTextDidChange(_ obj: Notification) {
        guard let field = obj.object as? NSTextField else { return }
        if field === passphraseField {
            model.clearUnlockError()
        } else if field === searchField {
            model.updateSearchQuery(searchField.stringValue)
        }
    }

    public func control(
        _ control: NSControl,
        textView: NSTextView,
        doCommandBy commandSelector: Selector
    ) -> Bool {
        if commandSelector == #selector(NSResponder.cancelOperation(_:)) {
            clearSecrets()
            model.cancelByUser()
            return true
        }
        if control === passphraseField {
            if commandSelector == #selector(NSResponder.insertNewline(_:)) {
                handleSubmitUnlock()
                return true
            }
            return false
        }
        if control === searchField {
            if commandSelector == #selector(NSResponder.moveDown(_:)) {
                model.moveSelection(delta: 1)
                return true
            }
            if commandSelector == #selector(NSResponder.moveUp(_:)) {
                model.moveSelection(delta: -1)
                return true
            }
            if commandSelector == #selector(NSResponder.insertNewline(_:)) {
                model.fillSelected()
                return true
            }
        }
        return false
    }

    @objc private func handleCancel() {
        clearSecrets()
        model.cancelByUser()
    }

    @objc private func handleTouchID() {
        model.promptTouchID()
    }

    @objc private func handleSubmitUnlock() {
        let pass = passphraseField.stringValue
        passphraseField.stringValue = ""
        model.submitPassphrase(pass)
    }

    @objc private func handleFillSelected() {
        model.fillSelected()
    }

    @objc private func handleOpenDeadbolt() {
        model.openDeadboltApp()
    }

    @objc private func handleRetry() {
        model.retryConnection()
    }

    // MARK: - Offscreen snapshot rendering (never opens a window)

    public func renderOffscreenPNG(
        appearanceName: NSAppearance.Name = .darkAqua,
        scale: CGFloat = 2.0
    ) -> Data? {
        let size = preferredSheetSize
        frame = NSRect(origin: .zero, size: size)
        appearance = NSAppearance(named: appearanceName)
        render(focusIfChanged: false)
        layoutSubtreeIfNeeded()

        let pixelsWide = Int(size.width * scale)
        let pixelsHigh = Int(size.height * scale)
        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: pixelsWide,
            pixelsHigh: pixelsHigh,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        ) else {
            return nil
        }
        rep.size = size
        if let targetAppearance = appearance {
            targetAppearance.performAsCurrentDrawingAppearance {
                cacheDisplay(in: bounds, to: rep)
            }
        } else {
            cacheDisplay(in: bounds, to: rep)
        }
        return rep.representation(using: .png, properties: [:])
    }
}
