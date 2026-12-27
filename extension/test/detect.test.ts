import { afterEach, describe, expect, test } from "bun:test"
import { findAccountTile, findProviderButton, scanPage, signInWithText } from "../src/content/detect"
import { eventTarget } from "../src/content/shadow"
import { isAccountPage, isChooserPage, isProviderPage, pageAccountOf, provider } from "../src/signin"
import { noteSubmitShell, pageFacts } from "../src/content/outcome"
import { scanForms } from "../src/content/forms"

function page(html: string, path = "/login", title = "") {
  history.replaceState(null, "", path)
  document.title = title
  document.body.innerHTML = html
}

const roles = () => scanPage().fields.map((f) => f.role)

afterEach(() => {
  document.body.innerHTML = ""
})

describe("login forms", () => {
  test("username and password", () => {
    page(`
      <form>
        <label for="u">Username</label><input id="u" name="username" autocomplete="username">
        <label for="p">Password</label><input id="p" type="password" name="password" autocomplete="current-password">
        <button type="submit">Sign in</button>
      </form>`)
    const result = scanPage()
    expect(result.kind).toBe("login")
    expect(result.fields.map((f) => f.role)).toEqual(["username", "password"])
    expect(result.submit?.textContent).toBe("Sign in")
  })

  test("email-first step", () => {
    page(
      `<h1>Sign in</h1>
      <form><input type="email" name="email" placeholder="you@example.com" autocomplete="username"><button>Continue</button></form>`,
      "/signin/identifier",
    )
    const result = scanPage()
    expect(result.kind).toBe("login")
    expect(result.fields.map((f) => f.role)).toEqual(["email"])
  })

  test("password step alone", () => {
    page(`<h1>Enter your password</h1><form><input type="password" name="passwd"><button>Next</button></form>`, "/signin/challenge")
    expect(scanPage().kind).toBe("login")
    expect(roles()).toEqual(["password"])
  })

  test("one box for an email or a phone number is an identifier, not a phone box", () => {
    page(`<form><label for="a">Email or Phone Number</label><input id="a" name="account"><label for="p">Password</label><input id="p" type="password"><button>Sign in</button></form>`)
    expect(roles()).toEqual(["username", "password"])
    page(`<form><label for="a">Mobile number</label><input id="a" type="tel" name="phone"><button>Continue</button></form>`, "/signin")
    expect(roles()).toEqual(["phone"])
  })

  test("hidden fields are ignored", () => {
    page(`
      <form>
        <input name="username"><input type="password" name="password">
        <div hidden><input type="password" name="trap"></div>
        <button>Log in</button>
      </form>`)
    expect(roles()).toEqual(["username", "password"])
  })

  test("a login form without <form>", () => {
    page(`<div><input name="login" placeholder="Email or username"><input type="password" placeholder="Password"><button>Log in</button></div>`)
    const result = scanPage()
    expect(result.kind).toBe("login")
    expect(result.fields.map((f) => f.role)).toEqual(["username", "password"])
  })
})

describe("other forms", () => {
  test("sign-up: new passwords, not a login", () => {
    page(
      `<h1>Create your account</h1>
      <form>
        <input type="email" name="email" autocomplete="email">
        <input type="password" name="password" autocomplete="new-password">
        <input type="password" name="confirm" autocomplete="new-password">
        <button>Create account</button>
      </form>`,
      "/signup",
    )
    const result = scanPage()
    expect(result.kind).toBe("signup")
    expect(result.fields.map((f) => f.role)).toEqual(["email", "new-password", "new-password"])
  })

  test("change password: current then new", () => {
    page(
      `<h1>Change password</h1>
      <form>
        <label for="a">Current password</label><input id="a" type="password" autocomplete="current-password">
        <label for="b">New password</label><input id="b" type="password" autocomplete="new-password">
        <label for="c">Confirm new password</label><input id="c" type="password" autocomplete="new-password">
        <button>Update password</button>
      </form>`,
      "/settings/security",
    )
    const result = scanPage()
    expect(result.kind).toBe("change-password")
    expect(result.fields.map((f) => f.role)).toEqual(["password", "new-password", "new-password"])
  })

  test("change password: explicit trio in account settings, autocomplete off", () => {
    page(
      `<h1>Account Settings</h1>
      <form>
        <label for="a">Current password</label><input id="a" type="password" autocomplete="off">
        <label for="b">New password</label><input id="b" type="password" autocomplete="off">
        <label for="c">Confirm password</label><input id="c" type="password" autocomplete="off">
        <button>Save changes</button>
      </form>`,
      "/settings",
    )
    const result = scanPage()
    expect(result.kind).toBe("change-password")
    expect(result.fields.map((f) => f.role)).toEqual(["password", "new-password", "new-password"])
  })

  test("one-time code split into boxes", () => {
    page(
      `<h1>Two-factor authentication</h1><p>Enter the 6-digit code from your authenticator app</p>
      <form>${'<input maxlength="1" inputmode="numeric">'.repeat(6)}<button>Verify</button></form>`,
      "/2fa",
    )
    const result = scanPage()
    expect(result.kind).toBe("mfa")
    expect(result.fields).toHaveLength(6)
    expect(result.fields.every((f) => f.role === "otp" && f.split === 6)).toBe(true)
  })

  test("one-time code in one box", () => {
    page(
      `<h1>Verify it's you</h1><form><label for="c">Authentication code</label><input id="c" name="otp" autocomplete="one-time-code" inputmode="numeric"><button>Verify</button></form>`,
      "/mfa",
    )
    expect(scanPage().kind).toBe("mfa")
    expect(roles()).toEqual(["otp"])
  })

  test("a code sent by text or email is the user's: a code step with nothing to fill", () => {
    for (const lede of ["We sent a 6-digit code to your phone ending in 0123.", "Check your email: we emailed you a code.", "Didn't get it? Resend"]) {
      page(
        `<h1>Verify it's you</h1><p>${lede}</p><form><label for="c">Verification code</label><input id="c" name="otp" autocomplete="one-time-code" inputmode="numeric"><button>Verify</button></form>`,
        "/mfa",
      )
      const result = scanPage()
      expect(result.kind).toBe("mfa")
      expect(result.fields).toEqual([])
    }
    // Split boxes too.
    page(`<h1>Check your phone</h1><p>We texted a code to •••• 0123.</p><form>${'<input maxlength="1" inputmode="numeric">'.repeat(6)}<button>Verify</button></form>`, "/2fa")
    expect(scanPage().fields).toEqual([])
  })

  test("an authenticator's code wins over a code the page could also send", () => {
    page(
      `<h1>Two-step verification</h1><p>Enter the code from your authenticator app.</p><form><label for="c">Code</label><input id="c" autocomplete="one-time-code"><button>Verify</button></form><a href="#">Send a code by text message instead</a>`,
      "/mfa",
    )
    expect(roles()).toEqual(["otp"])
  })

  test("a backup or recovery code is the user's", () => {
    page(`<h1>Two-step verification</h1><p>Enter the code from your authenticator app.</p><form><label for="c">Backup code</label><input id="c" autocomplete="one-time-code" maxlength="8"><button>Verify</button></form>`, "/mfa")
    expect(roles()).toEqual([])
    page(`<h1>Use a recovery code</h1><form><label for="c">Code</label><input id="c" autocomplete="one-time-code"><button>Verify</button></form>`, "/mfa")
    expect(roles()).toEqual([])
  })

  test("security questions are answers, not logins, masked or not", () => {
    page(
      `<h1>Answer your security questions</h1><form><label for="a">What was the name of your first pet?</label><input id="a" name="q1">
      <label for="b">On what street did you grow up?</label><input id="b" name="q2" type="password"><button>Continue</button></form>`,
      "/login/challenge",
    )
    expect(roles()).toEqual([])
    page(`<form><label for="a">Security answer</label><input id="a" type="password" name="answer"><button>Continue</button></form>`, "/login/challenge")
    expect(roles()).toEqual([])
    // A question that names a login field is still one.
    page(`<form><label for="u">What's your username?</label><input id="u" name="u"><label for="p">Password</label><input id="p" type="password"><button>Sign in</button></form>`, "/login")
    expect(roles()).toEqual(["username", "password"])
  })

  test("a search box is nothing", () => {
    page(`<form role="search"><input type="search" name="q" placeholder="Search"><button>Go</button></form>`, "/")
    const result = scanPage()
    expect(result.kind).toBeNull()
    expect(result.fields).toEqual([])
  })
})

describe("shadow DOM", () => {
  test("finds a login form inside open shadow roots", () => {
    page(`<login-card></login-card>`)
    const outer = document.querySelector("login-card")!.attachShadow({ mode: "open" })
    outer.innerHTML = `<form><input name="username" autocomplete="username"><password-box></password-box><button type="submit">Sign in</button></form>`
    const inner = outer.querySelector("password-box")!.attachShadow({ mode: "open" })
    inner.innerHTML = `<input type="password" name="password" autocomplete="current-password">`
    const result = scanPage()
    expect(result.kind).toBe("login")
    expect(result.fields.map((f) => f.role)).toEqual(["username", "password"])
    expect(result.fields[1].el.getRootNode()).toBe(inner)
  })
})

describe("events inside a closed shadow root", () => {
  /** A host with a closed root holding a box and a button, opened the way chrome.dom does for a content script. */
  function closedLogin() {
    document.body.innerHTML = `<div id="host"></div><button id="outside">Outside</button>`
    const host = document.getElementById("host")!
    const root = host.attachShadow({ mode: "closed" })
    root.innerHTML = `<input id="user"><button id="go">Sign in</button>`
    const g = globalThis as { chrome?: unknown }
    const before = g.chrome
    g.chrome = { dom: { openOrClosedShadowRoot: (el: Element) => (el === host ? root : null) } }
    const at = (event: Event) => {
      Object.defineProperty(event, "composedPath", { value: () => [host, document.body, document.documentElement, document] })
      return eventTarget(event)
    }
    return { host, root, at, restore: () => (g.chrome = before) }
  }

  test("a key, or a click the keyboard made, is about the element focused inside", () => {
    const { root, at, restore } = closedLogin()
    try {
      const go = root.getElementById("go") as HTMLButtonElement
      go.focus()
      // A keyboard click has clientX/Y 0, where the point is outside the root.
      root.elementFromPoint = () => document.getElementById("outside")
      expect(at(new MouseEvent("click", { detail: 0, clientX: 0, clientY: 0 }))).toBe(go)
      expect(at(new KeyboardEvent("keydown", { key: "Enter" }))).toBe(go)
    } finally {
      restore()
    }
  })

  test("a pointer click is about what's under it, and only inside the same root", () => {
    const { host, root, at, restore } = closedLogin()
    try {
      const user = root.getElementById("user")!
      root.elementFromPoint = () => user
      expect(at(new MouseEvent("click", { detail: 1, clientX: 20, clientY: 10 }))).toBe(user)
      root.elementFromPoint = () => document.getElementById("outside")
      expect(at(new MouseEvent("click", { detail: 1, clientX: 20, clientY: 10 }))).toBe(host)
    } finally {
      restore()
    }
  })
})

describe("frames", () => {
  // The content script runs in every frame, and each copy scans only its own
  // document. Which frames may receive logins is decided in the background
  // (see site.test.ts).
  test("the page around a login iframe has no login form of its own", () => {
    page(`<h1>Welcome</h1><iframe srcdoc="<form><input name=username><input type=password name=password><button>Sign in</button></form>"></iframe>`, "/")
    const result = scanPage()
    expect(result.kind).toBeNull()
    expect(result.fields).toEqual([])
  })

  test("inside the frame, the same markup is a login form", () => {
    page(`<form><input name="username"><input type="password" name="password"><button>Sign in</button></form>`, "/embed/login")
    expect(scanPage().kind).toBe("login")
  })
})

describe("sites that opt out", () => {
  const form = (attrs = "", fieldAttrs = "") => `
    <form ${attrs}>
      <input name="username" autocomplete="username" ${fieldAttrs}>
      <input type="password" name="password" autocomplete="current-password" ${fieldAttrs}>
      <button type="submit">Sign in</button>
    </form>`

  test("on the field, the form or the page", () => {
    for (const mark of ["data-1p-ignore", "data-op-ignore", 'data-lpignore="true"', "data-bwignore", 'data-form-type="other"', "data-deadbolt-ignore"]) {
      page(form(mark))
      expect(scanPage().fields).toEqual([])
      page(form("", mark))
      expect(scanPage().fields).toEqual([])
    }
    page(form())
    document.body.setAttribute("data-1p-ignore", "")
    expect(scanPage().fields).toEqual([])
    document.body.removeAttribute("data-1p-ignore")
    page(form('data-lpignore="false"', 'data-1p-ignore="false"'))
    expect(roles()).toEqual(["username", "password"])
  })
})

describe("what the page shows after a sign-in", () => {
  const facts = (html: string, username?: string, path = "/", title = "") => {
    page(html, path, title)
    const scan = scanPage()
    return pageFacts(scan.kind, scan.fields, username)
  }

  test("a signed-in page with the account and Sign out", () => {
    const f = facts(`<header><span>alex@example.com</span><a href="/logout">Sign out</a></header><h1>Dashboard</h1>`, "alex@example.com", "/home")
    expect(f).toEqual({ loginForm: false, passwordEmpty: false, mfa: false, error: false, challenge: false, account: true, signOut: true, loginish: false })
  })

  test("an email's name before the @, in a label", () => {
    expect(facts(`<img alt="Avatar for kitsune" src="a.png">`, "kitsune@example.com").account).toBe(true)
    expect(facts(`<p>Welcome</p>`, "alex@example.com").account).toBe(false)
    // Whole words, and four characters at least.
    expect(facts(`<p>Your balsam</p>`, "sam").account).toBe(false)
    expect(facts(`<p>sam</p>`, "sam").account).toBe(false)
    expect(facts(`<p>Administrator tools</p>`, "admin").account).toBe(false)
    expect(facts(`<p>Signed in as admin.</p>`, "admin").account).toBe(true)
    expect(facts(`<p>Hi kitsune!</p>`, "kitsune@example.com").account).toBe(true)
    expect(facts(`<p>kitsunes</p>`, "kitsune@example.com").account).toBe(false)
    // Not hidden text or a field's value.
    expect(facts(`<p hidden>alex@example.com</p><input value="alex@example.com">`, "alex@example.com").account).toBe(false)
  })

  test("an error, in an alert or an error box", () => {
    expect(facts(`<div role="alert">Incorrect password. Try again.</div>`).error).toBe(true)
    expect(facts(`<p class="form-Error">Too many attempts</p>`).error).toBe(true)
    expect(facts(`<p class="login-error">Mot de passe incorrect</p>`).error).toBe(true)
    expect(facts(`<div role="alert">Welcome back!</div><p>Incorrect is a word</p>`).error).toBe(false)
    expect(facts(`<div role="alert" hidden>Wrong password</div>`).error).toBe(false)
    // Generic words count only by a login form; notice boxes only short and by it.
    expect(facts(`<div role="alert">Your trial expired</div>`).error).toBe(false)
    expect(facts(`<div class="alert">Wrong password</div>`).error).toBe(false)
    expect(facts(`<div aria-live="polite">Upload failed</div>`).error).toBe(false)
    const login = `<form><input name="username" autocomplete="username"><input type="password" autocomplete="current-password"><button>Sign in</button></form>`
    expect(facts(`<div class="alert">Session expired. Try again.</div>${login}`, undefined, "/login").error).toBe(true)
    expect(facts(`<div role="alert">Account locked</div>${login}`, undefined, "/login").error).toBe(true)
    // A whole section that happens to be an error box isn't read.
    expect(facts(`<div class="errors">${"<p>Wrong password</p>".repeat(20)}</div>`).error).toBe(false)
  })

  test("the form back with an empty password, and a field marked invalid", () => {
    const f = facts(`<form><input name="username" autocomplete="username" aria-invalid="true"><input type="password" autocomplete="current-password"><button>Sign in</button></form>`, "alex", "/login")
    expect(f).toMatchObject({ loginForm: true, passwordEmpty: true, error: true, loginish: true })
  })

  test("a challenge", () => {
    expect(facts(`<p>Checking your browser</p>`, undefined, "/", "Just a moment...").challenge).toBe(true)
    // (happy-dom loads no frames, so captcha frames are left to the e2e run.)
    expect(facts(`<div class="g-recaptcha" data-size="invisible"></div>`).challenge).toBe(false)
    expect(facts(`<div class="cf-turnstile"></div>`).challenge).toBe(true)
    // A captcha box counts only on a login form.
    page(`<input id="c">`)
    const el = document.getElementById("c") as HTMLInputElement
    const captcha = [{ el, role: "captcha" as const, owner: { form: null, parent: el.parentNode } }]
    expect(pageFacts(null, captcha).challenge).toBe(false)
    expect(pageFacts("login", captcha).challenge).toBe(true)
  })

  test("a code step", () => {
    const f = facts(`<form><label for="c">Authentication code</label><input id="c" autocomplete="one-time-code" inputmode="numeric"><button>Verify</button></form>`, "alex", "/mfa")
    expect(f).toMatchObject({ mfa: true, loginForm: false })
  })

  describe("a single-page app's signed-in shell", () => {
    /** The background's probe after a submit that hasn't failed, in the document that made it. */
    const signedIn = (html: string, path = "/dashboard", search = "") => {
      page(html, path + search, "")
      const scan = scanPage()
      return pageFacts(scan.kind, scan.fields, "alex@example.com", false, true).signOut
    }
    /** A login form submitted with `before` beside it, then swapped for `after` without a page load. */
    const submitThen = (before: string, after: string, path = "/dashboard") => {
      page(before, "/login", "")
      noteSubmitShell()
      const result = signedIn(after, path)
      page("", "/", "")
      noteSubmitShell()
      return result
    }
    const login = `<form><input name="username" autocomplete="username"><input type="password" autocomplete="current-password"><button>Continue</button></form>`
    const menu = `<header><button aria-label="Account menu" aria-haspopup="menu"><img src="a.png" alt=""></button></header>`

    test("an account menu, a profile button or an avatar menu counts as Sign out", () => {
      expect(signedIn(`${menu}<h1>Projects</h1>`)).toBe(true)
      expect(signedIn(`<div><button aria-haspopup="true"><img src="a.png" alt="Your avatar"></button></div>`, "/somewhere")).toBe(true)
      expect(signedIn(`<header><button aria-label="Signed in as Alex Mercer">AM</button></header>`, "/")).toBe(true)
      // On an app's own path, a header button opening a menu that's only a picture.
      expect(signedIn(`<header><button aria-haspopup="menu"><svg></svg></button></header>`)).toBe(true)
    })

    test("signed-out pages' controls don't", () => {
      expect(signedIn(`<header><a href="/signup">Create account</a><a href="/somewhere">Sign in to your account</a></header>`, "/")).toBe(false)
      // A store's signed-out header: a plain Account link, or one to its account page.
      expect(signedIn(`<header><a href="/account">Account</a></header>`, "/")).toBe(false)
      expect(signedIn(`<header><a href="/me">My Account</a></header>`, "/")).toBe(false)
      expect(signedIn(`<header><a href="/account" aria-haspopup="menu">Account menu</a></header>`, "/")).toBe(false)
      expect(signedIn(`<nav><a href="/me" title="Profile">Me</a></nav>`)).toBe(false)
      expect(signedIn(`<nav><button aria-haspopup="menu">Products</button></nav>`, "/home")).toBe(false)
      // A hamburger: unlabelled, only aria-expanded, or named as the page's menu.
      expect(signedIn(`<header><button aria-expanded="false"><svg></svg></button></header>`)).toBe(false)
      expect(signedIn(`<header><button class="nav-toggle" aria-haspopup="menu"><svg></svg></button></header>`)).toBe(false)
      expect(signedIn(`<header><button id="theme" aria-haspopup="true"><svg></svg></button></header>`)).toBe(false)
      expect(signedIn(`<header><button aria-haspopup="menu"><svg></svg></button></header>`, "/pricing")).toBe(false)
      expect(signedIn(`<header><button aria-haspopup="menu"><svg></svg></button></header>`, "/account")).toBe(false)
      expect(signedIn(`<main><button>Profile</button></main>`, "/")).toBe(false)
      expect(signedIn(`<header><button aria-label="Account menu" aria-haspopup="menu" hidden></button></header>`)).toBe(false)
    })

    test("never beside a Sign in control, an error in the URL, or a failure in a status region", () => {
      expect(signedIn(`${menu}<a href="/somewhere">Sign in</a>`)).toBe(false)
      expect(signedIn(`${menu}<button>Log in</button>`)).toBe(false)
      expect(signedIn(menu, "/dashboard", "?error=1")).toBe(false)
      expect(signedIn(menu, "/dashboard", "?x=1&invalid")).toBe(false)
      expect(signedIn(`${menu}<div role="status">Incorrect password</div>`)).toBe(false)
      expect(signedIn(`${menu}<div aria-live="polite">Invalid email or password</div>`)).toBe(false)
    })

    test("never with an error, the login form, a password box, a code step, or on a sign-in URL", () => {
      page(`${menu}<div role="alert">Incorrect password</div>`, "/dashboard", "")
      expect(pageFacts(null, [], "alex@example.com", false, true)).toMatchObject({ error: true, signOut: false })
      expect(signedIn(menu + login)).toBe(false)
      expect(signedIn(`${menu}<div><input type="password" name="pin"></div>`)).toBe(false)
      expect(signedIn(`${menu}<form><label for="c">Authentication code</label><input id="c" autocomplete="one-time-code" inputmode="numeric"><button>Verify</button></form>`)).toBe(false)
      expect(signedIn(menu, "/login")).toBe(false)
    })

    test("only a shell that came with the sign-in: one already beside the login form doesn't count", () => {
      // A login modal over a page whose header already shows an account menu.
      expect(submitThen(`${menu}<dialog open>${login}</dialog>`, `${menu}<h1>Projects</h1>`)).toBe(false)
      expect(submitThen(login, `${menu}<h1>Projects</h1>`)).toBe(true)
    })

    test("only in the background's probe after a submit: the corner offer's probe and a failed or navigated sign-in don't ask for it", () => {
      // Without `shell` (bg/save.ts sends it only for an unfailed submit in the same document), no shell counts.
      page(menu, "/dashboard", "")
      expect(pageFacts(null, [], undefined, false).signOut).toBe(false)
      expect(pageFacts(null, [], undefined, false, true).signOut).toBe(true)
    })
  })
})

describe("sign in with a provider", () => {
  const google = provider("google")

  test("button text that asks to sign in with the provider, and little else", () => {
    for (const yes of ["Sign in with Google", "Continue with Google", "Log in via Google", "SIGN IN WITH GOOGLE", "Sign up with Google", "Continue with your Google account", "Google – Sign in"])
      expect([yes, signInWithText(yes, google)]).toEqual([yes, true])
    for (const no of ["Sign in with Google to sync your calendar", "Share on Google", "Follow us on Google", "Google", "Sign in", "Continue with Apple", "Learn how we use Google to sign you in"])
      expect([no, signInWithText(no, google)]).toEqual([no, false])
    expect(signInWithText("Continue with your Apple ID", provider("apple"))).toBe(true)
    expect(signInWithText("Sign in with X", provider("x"))).toBe(true)
    expect(signInWithText("Sign in to X Corp's blog with your email", provider("x"))).toBe(false)
  })

  test("finds the site's button, not a sentence about it or a share button", () => {
    page(`<p><a href="/about">Sign in with Google to sync your calendar</a></p>
      <button id="share">Share on Google</button>
      <div class="social"><button id="go" type="button"><img alt="" src="g.svg"><span>Continue with Google</span></button></div>`, "/login")
    expect(findProviderButton(google)?.id).toBe("go")
    page(`<a id="tagged" href="/auth/google" data-provider="google"><img alt="Google"></a>`, "/login")
    expect(findProviderButton(google)?.id).toBe("tagged")
    page(`<div id="gis" class="g_id_signin"></div>`, "/login")
    expect(findProviderButton(google)?.id).toBe("gis")
    page(`<button>Share on Google</button><a href="/x">Sign in with Google to sync your calendar</a>`, "/login")
    expect(findProviderButton(google)).toBeNull()
  })

  test("finds the chooser tile for the account", () => {
    page(`<ul><li><div role="link" id="a" data-identifier="other@gmail.com">Other<br>other@gmail.com</div></li>
      <li><div role="link" id="b" data-identifier="Alex@Gmail.com">Alex<br>alex@gmail.com</div></li></ul>`, "/signin")
    expect(findAccountTile("alex@gmail.com")?.id).toBe("b")
    // Never by text alone: the page's own text could name anyone.
    page(`<ul><li id="c"><button id="d">Alex Mercer alex@gmail.com</button></li></ul>`, "/signin")
    expect(findAccountTile("alex@gmail.com")).toBeNull()
    expect(findAccountTile("someone@gmail.com")).toBeNull()
  })

  test("provider pages: its own hosts over https; .test hosts only in an e2e build", () => {
    expect(isProviderPage(google, "https://accounts.google.com/signin")).toBe(true)
    expect(isProviderPage(google, "http://accounts.google.com/signin")).toBe(false)
    expect(isProviderPage(google, "http://accounts.google.test:8080/x")).toBe(false)
    expect(isProviderPage(google, "https://accounts.google.test/x")).toBe(false)
    expect(isProviderPage(google, "https://mail.google.com/")).toBe(false)
    expect(isProviderPage(provider("Acme SSO"), "https://acme.com/")).toBe(false)
    // Only Google's chooser gets the account; GitHub's pages are its users' too.
    expect(isChooserPage(google, "https://accounts.google.com/")).toBe(true)
    expect(isChooserPage(provider("github"), "https://github.com/login")).toBe(false)
    expect(isProviderPage(provider("github"), "https://github.com/login")).toBe(true)
    // A page-set account narrows the menu only on Google's sign-in host.
    expect(isAccountPage("https://accounts.google.com/v3/signin/challenge/pwd")).toBe(true)
    expect(isAccountPage("https://idmsa.apple.com/appleauth/auth/signin")).toBe(true)
    expect(isAccountPage("http://accounts.google.com/")).toBe(false)
    expect(isAccountPage("https://github.com/login")).toBe(false)
    expect(isAccountPage("https://accounts.google.com.evil.example/")).toBe(false)
    expect(pageAccountOf(" jordan@example.com ")).toBe("jordan@example.com")
    expect(pageAccountOf("alex")).toBe("alex")
    expect(pageAccountOf("Ryan Vogel")).toBeUndefined()
    expect(pageAccountOf(`${"a".repeat(496)}@b.co`)).toBeUndefined()
    const g = globalThis as { DEADBOLT_E2E?: boolean }
    g.DEADBOLT_E2E = true
    try {
      expect(isProviderPage(google, "http://accounts.google.test:8080/x")).toBe(true)
      expect(isProviderPage(google, "http://accounts.google.com.evil.test/x")).toBe(false)
    } finally {
      delete g.DEADBOLT_E2E
    }
  })
})

describe("identity and payment forms", () => {
  const formRoles = () => scanForms().map((f) => f.role)

  test("a US shipping address by autocomplete tokens", () => {
    page(`<form>
      <input autocomplete="shipping name"><input autocomplete="shipping street-address">
      <input autocomplete="shipping address-level2"><input autocomplete="shipping address-level1">
      <input autocomplete="shipping postal-code"><select autocomplete="shipping country"><option value="US">United States</option></select>
      <input type="tel" autocomplete="shipping tel"><input type="email" autocomplete="email">
    </form>`, "/checkout")
    const fields = scanForms()
    expect(fields.map((f) => f.role)).toEqual(["name", "street-address", "address-level2", "address-level1", "postal-code", "country", "tel", "email"])
    expect(fields.every((f) => f.kind === "identity")).toBe(true)
  })

  test("labels only, in English, German and French", () => {
    page(`<form>
      <label for="a">First name</label><input id="a"><label for="b">Last name</label><input id="b">
      <label for="c">Straße und Hausnummer</label><input id="c"><label for="d">PLZ</label><input id="d">
      <label for="e">Ville</label><input id="e"><label for="f">Pays</label><input id="f">
      <label for="g">Téléphone</label><input id="g">
    </form>`, "/checkout")
    expect(formRoles()).toEqual(["given-name", "family-name", "address-line1", "postal-code", "address-level2", "country", "tel"])
  })

  test("names and placeholders without labels", () => {
    page(`<form><input name="billing_first_name"><input name="billing_last_name"><input placeholder="Apartment, suite, etc."><input name="zip"></form>`, "/checkout")
    expect(formRoles()).toEqual(["given-name", "family-name", "address-line2", "postal-code"])
  })

  test("billing and shipping sections by fieldset", () => {
    page(`<form>
      <fieldset><legend>Shipping address</legend><label for="a">Address</label><input id="a"><label for="b">City</label><input id="b"></fieldset>
      <fieldset><legend>Billing address</legend><label for="c">Address</label><input id="c"><label for="d">City</label><input id="d"></fieldset>
    </form>`, "/checkout")
    const fields = scanForms()
    expect(fields.map((f) => f.role)).toEqual(["address-line1", "address-level2", "address-line1", "address-level2"])
    expect(fields[0].section).toBe(fields[1].section)
    expect(fields[0].section).not.toBe(fields[2].section)
    expect(fields[2].section).toContain("billing")
  })

  test("a repeated role starts a new section", () => {
    page(`<form><input autocomplete="address-line1"><input autocomplete="postal-code"><input autocomplete="address-line1"><input autocomplete="postal-code"></form>`, "/checkout")
    const [a, b, c] = scanForms()
    expect(a.section).toBe(b.section)
    expect(c.section).not.toBe(a.section)
  })

  test("a second street line by its wording, not only its number", () => {
    // Between a city and a postal code, so only its own words can say what it is.
    const roleOf = (label: string) => {
      page(`<form><label for="a">City</label><input id="a"><label for="b">${label}</label><input id="b"><label for="c">ZIP</label><input id="c"></form>`, "/checkout")
      return scanForms().find((f) => f.el.id === "b")?.role
    }
    const second = ["Current Address Continued", "Address (cont.)", "Address cont'd", "Street Address 2", "Address Line Two", "Second address line", "Line 2", "Mailing address 2", "Additional address information", "Secondary address", "Extra address details", "Care of", "C/O"]
    expect(second.map((label) => [label, roleOf(label)])).toEqual(second.map((label) => [label, "address-line2"]))
    // "Contact" and "Continue" aren't "cont."; an address that's merely somebody's is still a first line.
    const first = ["Contact address", "Address to continue with", "Street address"]
    expect(first.map((label) => [label, roleOf(label)])).toEqual(first.map((label) => [label, "address-line1"]))
  })

  // A payout form's mailing address: its second line is "… Continued", with no number anywhere and no autocomplete.
  test("an address and its continued line are one section with their city, country, state and postal code", () => {
    page(`<form>
      <label for="fn">*First Name</label><input id="fn"><label for="ln">*Last Name</label><input id="ln">
      <label for="st">*Current Address</label><input id="st" maxlength="40"><label for="more">Current Address Continued</label><input id="more" maxlength="40">
      <label for="ci">*City</label><input id="ci">
      <label for="co">*Country</label><select id="co"><option value="0">Select</option><option value="US">United States</option></select>
      <label for="re">*State</label><select id="re"><option value="0">Select</option></select>
      <label for="zp">*Zip Code</label><input id="zp">
    </form>`, "/payment")
    const fields = scanForms()
    expect(fields.map((f) => f.role)).toEqual(["given-name", "family-name", "address-line1", "address-line2", "address-level2", "country", "address-level1", "postal-code"])
    expect(new Set(fields.map((f) => f.section)).size).toBe(1)
  })

  test("street boxes one after the other are one address's lines", () => {
    page(`<form>
      <label for="a">Street Address</label><input id="a"><label for="b">Street Address (optional)</label><input id="b">
      <label for="c">City</label><input id="c"><label for="d">Postal Code</label><input id="d">
    </form>`, "/checkout")
    let fields = scanForms()
    expect(fields.map((f) => f.role)).toEqual(["address-line1", "address-line2", "address-level2", "postal-code"])
    expect(new Set(fields.map((f) => f.section)).size).toBe(1)
    // Three of them, the first marked by the site: the two guessed after it follow on.
    page(`<form><label for="a">Address</label><input id="a" autocomplete="address-line1"><input id="b" name="address_b" aria-label="Address"><input id="c" name="address_c" aria-label="Address"><label for="d">City</label><input id="d"></form>`, "/checkout")
    fields = scanForms()
    expect(fields.map((f) => f.role)).toEqual(["address-line1", "address-line2", "address-line3", "address-level2"])
    expect(new Set(fields.map((f) => f.section)).size).toBe(1)
  })

  test("two addresses in one form, each with its city and postal code, are still two sections", () => {
    const block = (p: string, second: boolean) =>
      `<label for="${p}a">Street Address</label><input id="${p}a">${second ? `<label for="${p}b">Street Address (optional)</label><input id="${p}b">` : ""}
       <label for="${p}c">City</label><input id="${p}c"><label for="${p}s">State</label><input id="${p}s"><label for="${p}z">Postal Code</label><input id="${p}z">`
    page(`<form><h2>Shipping address</h2>${block("s", true)}<h2>Billing address</h2>${block("b", false)}</form>`, "/checkout")
    const fields = scanForms()
    expect(fields.map((f) => f.role)).toEqual(["address-line1", "address-line2", "address-level2", "address-level1", "postal-code", "address-line1", "address-level2", "address-level1", "postal-code"])
    const sections = [...new Set(fields.map((f) => f.section))]
    expect(sections.length).toBe(2)
    expect(fields.map((f) => sections.indexOf(f.section))).toEqual([0, 0, 0, 0, 0, 1, 1, 1, 1])
  })

  test("a street box that names another address, or that the site marked, is no second line", () => {
    // Each address on one line: "Work address" isn't the home address's second line.
    page(`<form><label for="n">Full name</label><input id="n"><label for="a">Home address</label><input id="a"><label for="b">Work address</label><input id="b"></form>`, "/profile")
    expect(scanForms().map((f) => [f.el.id, f.role])).toEqual([["n", "name"], ["a", "address-line1"]])
    page(`<form><input id="a" autocomplete="shipping address-line1"><input id="b" autocomplete="billing address-line1"></form>`, "/checkout")
    expect(formRoles()).toEqual(["address-line1", "address-line1"])
    page(`<form><input id="a" autocomplete="address-line1"><input id="b" autocomplete="address-line1"><input autocomplete="postal-code"></form>`, "/checkout")
    const [a, b] = scanForms()
    expect([a.role, b.role]).toEqual(["address-line1", "address-line1"])
    expect(a.section).not.toBe(b.section)
  })

  test("an address box in another fieldset, another part of the page, or that says it's a different one, is no second line", () => {
    const second = () => scanForms().find((f) => f.el.id === "b")?.role
    // Two fieldsets, each with one "Address" box: the legends name the addresses, the boxes don't.
    const sets = (work: string) =>
      `<form><label for="n">Full name</label><input id="n"><fieldset><legend>Home address</legend><label for="a">Address</label><input id="a"></fieldset>${work}</form>`
    page(sets(`<fieldset><legend>Work address</legend><label for="b">Address</label><input id="b"></fieldset>`), "/profile")
    expect(second()).not.toBe("address-line2")
    // One fieldset around both boxes is still one address.
    page(`<form><label for="n">Full name</label><input id="n"><fieldset><legend>Home address</legend><label for="a">Address</label><input id="a"><input id="b" name="address_b" aria-label="Address"></fieldset></form>`, "/profile")
    expect(second()).toBe("address-line2")
    // No form: two sections of the page are two clusters.
    page(`<section><h2>Home</h2><label for="n">Full name</label><input id="n"><label for="a">Address</label><input id="a"></section><section><h2>Work</h2><label for="b">Address</label><input id="b"><label for="c">City</label><input id="c"></section>`, "/profile")
    expect(second()).toBe("address-line1")
    page(`<form><label for="n">Full name</label><input id="n"><label for="a">Address</label><input id="a"><label for="b">Different address</label><input id="b"></form>`, "/profile")
    expect(second()).not.toBe("address-line2")
    page(`<form><label for="n">Full name</label><input id="n"><label for="a">Mailing address</label><input id="a"><label for="b">Primary address</label><input id="b"></form>`, "/profile")
    expect(second()).not.toBe("address-line2")
  })

  test("a box between two street boxes parts them, whether or not it's a field of ours", () => {
    const fields = (label: string, name = "") => {
      page(`<form><label for="n">Full name</label><input id="n"><label for="a">Address</label><input id="a"><label for="y">${label}</label><input id="y" name="${name}"><label for="b">Address</label><input id="b"><label for="c">City</label><input id="c"></form>`, "/apply")
      return scanForms().map((f) => [f.el.id, f.role])
    }
    const two = [["n", "name"], ["a", "address-line1"], ["b", "address-line1"], ["c", "address-level2"]]
    // How long somebody has lived there is no line of the address, for all that it says "address", and its name does too.
    expect(fields("Years at address", "address_years")).toEqual(two)
    expect(fields("How long have you lived at this address?", "address_duration")).toEqual(two)
    expect(fields("Monthly rent")).toEqual(two)
  })

  test("a card: number, expiry as one box, code, name on card", () => {
    page(`<form>
      <label for="n">Card number</label><input id="n" inputmode="numeric">
      <label for="e">Expiration date</label><input id="e" placeholder="MM / YY">
      <label for="c">CVC</label><input id="c">
      <label for="h">Name on card</label><input id="h">
    </form>`, "/checkout")
    const fields = scanForms()
    expect(fields.map((f) => f.role)).toEqual(["cc-number", "cc-exp", "cc-csc", "cc-name"])
    expect(fields.every((f) => f.kind === "card")).toBe(true)
  })

  test("expiry as month and year selects, read from their options", () => {
    const year = new Date().getFullYear()
    const months = Array.from({ length: 12 }, (_, i) => `<option>${String(i + 1).padStart(2, "0")}</option>`).join("")
    const years = Array.from({ length: 10 }, (_, i) => `<option>${year + i}</option>`).join("")
    page(`<form><input autocomplete="cc-number"><select name="m"><option value="">Month</option>${months}</select><select name="y"><option value="">Year</option>${years}</select></form>`, "/pay")
    expect(formRoles()).toEqual(["cc-number", "cc-exp-month", "cc-exp-year"])
  })

  test("birthday selects outside a card", () => {
    const years = Array.from({ length: 60 }, (_, i) => `<option>${1950 + i}</option>`).join("")
    const days = Array.from({ length: 31 }, (_, i) => `<option>${i + 1}</option>`).join("")
    const months = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"].map((m) => `<option>${m}</option>`).join("")
    page(`<form><select name="d">${days}</select><select name="mo">${months}</select><select name="yr">${years}</select></form>`, "/profile")
    expect(formRoles()).toEqual(["bday-day", "bday-month", "bday-year"])
  })

  test("a card number split over four boxes", () => {
    page(`<form><label for="a">Card number</label><input id="a" maxlength="4"><input maxlength="4"><input maxlength="4"><input maxlength="4"><label for="c">CVV</label><input id="c" maxlength="4"></form>`, "/pay")
    const fields = scanForms()
    expect(fields.map((f) => f.role)).toEqual(["cc-number", "cc-number", "cc-number", "cc-number", "cc-csc"])
    expect(fields[0].split).toBe(4)
  })

  test("login fields, coupons and opted-out fields aren't forms", () => {
    page(`<form>
      <input autocomplete="username"><input type="password" autocomplete="current-password">
      <label for="g">Gift card number</label><input id="g">
      <label for="x">First name</label><input id="x" data-1p-ignore>
    </form>`)
    expect(scanForms()).toEqual([])
  })

  test("labels ending in name that aren't a person's name", () => {
    page(`<form>
      <label for="a">Street name</label><input id="a"><label for="b">City name</label><input id="b">
      <label for="c">State name</label><input id="c"><label for="d">Country name</label><input id="d">
      <label for="e">Company name</label><input id="e"><label for="f">Region name</label><input id="f">
      <label for="g">Name</label><input id="g">
    </form>`, "/checkout")
    expect(formRoles()).toEqual(["address-line1", "address-level2", "address-level1", "country", "organization", "address-level1", "name"])
  })

  test("a lone email box isn't an address form, unless the site marks it", () => {
    page(`<form><label for="n">Newsletter</label><input id="n" type="email"></form><form><label for="e">Your email</label><input id="e" type="email"></form>`, "/")
    expect(scanForms()).toEqual([])
    page(`<form><input type="email" autocomplete="email"></form>`, "/")
    expect(formRoles()).toEqual(["email"])
  })

  test("login detection doesn't change on a checkout page", () => {
    page(`<h1>Checkout</h1><form><input type="email" autocomplete="email"><input autocomplete="given-name"><input autocomplete="address-line1"><button>Continue to shipping</button></form>`, "/checkout")
    expect(scanPage().kind).toBeNull()
  })

  test("sign-up form promotes copy-pasted autocomplete=current-password to new-password unless paired with new-password", () => {
    page(
      `<h1>Create an account</h1>
      <form action="/sign-up" method="post">
        <label for="e">Email</label><input id="e" type="email" name="email" autocomplete="email">
        <label for="p">Password</label><input id="p" type="password" name="password" autocomplete="current-password">
        <label><input type="checkbox" name="terms">I agree to the Terms of Service</label>
        <button type="submit">Sign up</button>
      </form>
      <p>Already registered? <a href="/sign-in">Sign in</a></p>`,
      "/app/sign-up",
    )
    const single = scanPage()
    expect(single.kind).toBe("signup")
    expect(single.fields.map((f) => f.role)).toEqual(["email", "new-password"])

    // Both password and confirm box mistakenly tagged current-password on a sign-up form.
    page(
      `<h1>Create an account</h1>
      <form action="/register" method="post">
        <label for="e">Email</label><input id="e" type="email" autocomplete="email">
        <label for="p">Password</label><input id="p" type="password" autocomplete="current-password">
        <label for="c">Confirm password</label><input id="c" type="password" autocomplete="current-password">
        <button type="submit">Sign up</button>
      </form>`,
      "/register",
    )
    const pair = scanPage()
    expect(pair.kind).toBe("signup")
    expect(pair.fields.map((f) => f.role)).toEqual(["email", "new-password", "new-password"])

    // When a separate new-password box exists beside current-password, keep current-password as password.
    page(
      `<h1>Create an account</h1>
      <form action="/register" method="post">
        <label for="cur">Current password</label><input id="cur" type="password" autocomplete="current-password">
        <label for="np">New password</label><input id="np" type="password" autocomplete="new-password">
        <button type="submit">Sign up</button>
      </form>`,
      "/register",
    )
    const mixed = scanPage()
    expect(mixed.kind).toBe("signup")
    expect(mixed.fields.map((f) => f.role)).toEqual(["password", "new-password"])

    // Ordinary login page with a Sign up link still stays login / password.
    page(
      `<h1>Sign in</h1>
      <form action="/login" method="post">
        <label for="e">Email</label><input id="e" type="email" autocomplete="email">
        <label for="p">Password</label><input id="p" type="password" autocomplete="current-password">
        <button type="submit">Sign in</button>
      </form>
      <p>Don't have an account? <a href="/sign-up">Sign up</a></p>`,
      "/login",
    )
    const login = scanPage()
    expect(login.kind).toBe("login")
    expect(login.fields.map((f) => f.role)).toEqual(["email", "password"])
  })

  test("bare two-field email + password form whose own primary button says Sign up classifies as signup without false positives", () => {
    page(
      `<form method="post">
        <label for="e">Email</label><input id="e" type="email" autocomplete="email">
        <label for="p">Password</label><input id="p" type="password">
        <button type="submit">Sign up</button>
      </form>`,
      "/",
    )
    const bare = scanPage()
    expect(bare.kind).toBe("signup")
    expect(bare.fields.map((f) => f.role)).toEqual(["email", "new-password"])

    // Even when copy-pasting current-password onto a bare form whose own primary button says Create account.
    page(
      `<form method="post">
        <label for="e">Email</label><input id="e" type="email" autocomplete="email">
        <label for="p">Password</label><input id="p" type="password" autocomplete="current-password">
        <button type="submit">Create account</button>
      </form>`,
      "/",
    )
    const create = scanPage()
    expect(create.kind).toBe("signup")
    expect(create.fields.map((f) => f.role)).toEqual(["email", "new-password"])

    // Secondary Create account button beside a Continue submit stays login on /login.
    page(
      `<form method="post">
        <input type="email" autocomplete="email">
        <input type="password" autocomplete="current-password">
        <button type="submit">Continue</button>
        <button type="button">Create account</button>
      </form>`,
      "/login",
    )
    expect(scanPage().kind).toBe("login")

    // Password-only confirmation prompt with no identifier field stays login, not signup.
    page(
      `<form method="post">
        <input type="password" autocomplete="current-password">
        <button type="submit">Register</button>
      </form>`,
      "/confirm",
    )
    expect(scanPage().kind).toBe("login")

    // A login form whose own button says Sign in stays login even next to a Sign up link.
    page(
      `<form method="post">
        <input type="email" autocomplete="email">
        <input type="password" autocomplete="current-password">
        <button type="submit">Sign in</button>
      </form><a href="/signup">Sign up</a>`,
      "/",
    )
    expect(scanPage().kind).toBe("login")
  })
})
