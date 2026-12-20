# Text of privacy cleaning (part G). Ids start with "privacy-".
# $browser is one of: chrome, edge, firefox.
# $kind is one of: cookies, history, form-data, recent-documents, jump-lists.

privacy-browser = { $browser ->
        [chrome] Google Chrome
        [edge] Microsoft Edge
       *[firefox] Mozilla Firefox
    }

## Item names

privacy-item-browser = { $kind ->
        [cookies] Cookies
        [history] History
       *[form-data] Saved form entries
    } in { $browser ->
        [chrome] Google Chrome
        [edge] Microsoft Edge
       *[firefox] Mozilla Firefox
    } (profile { $profile })
privacy-item-windows = { $kind ->
        [recent-documents] Recent documents list
       *[jump-lists] File Explorer Jump List
    }

## What is lost (shown first)

privacy-loss-cookies = You will be signed out of websites: cookies hold sign-in information.
privacy-loss-history = The list of pages you visited is lost. In Firefox, history and bookmarks share one file, so only the browser's own page can clear history alone.
privacy-loss-form-data = Saved form entries (autofill suggestions) are lost.
privacy-loss-recent-documents = The Recent list of documents in File Explorer and the Start menu is emptied.
privacy-loss-jump-lists = The Recent and Frequent entries of the app's Jump List are emptied; pinned items stay.

## Limits shown with an item

privacy-note-browser-page = The default is the browser's own clear-data page: it removes only what you pick there, over the time range you choose.
privacy-note-native-cookies = Candor can also move the cookie files themselves to quarantine, with a manifest, while { $browser ->
        [chrome] Google Chrome
        [edge] Microsoft Edge
       *[firefox] Mozilla Firefox
    } is closed.
privacy-note-firefox-places = In Firefox, history and bookmarks share places.sqlite, so Candor never removes that file; use Firefox's own page.
privacy-note-page-only = Only { $browser ->
        [chrome] Google Chrome
        [edge] Microsoft Edge
       *[firefox] Mozilla Firefox
    } can clear this selectively; Candor never removes this file.
privacy-note-jump-lists-app = Only File Explorer's Jump List is cleared; other apps keep theirs.

## Notes of a native (whole-file) plan, after the losses

privacy-plan-note-closed = Keep { $browser ->
        [chrome] Google Chrome
        [edge] Microsoft Edge
       *[firefox] Mozilla Firefox
    } closed until the run finishes: Candor checks again right before it moves anything.
privacy-plan-note-why = Read this before you confirm the plan.
privacy-plan-note-quarantine = The cookie files go to quarantine with a manifest, so you can restore them. Items quarantined on the same disk free no space until the quarantine is purged.

## Secure overwrite

privacy-overwrite-hdd = Secure overwrite writes over the file once, in place, before it is removed. Windows shadow copies may still hold older copies.
privacy-overwrite-ssd = Secure overwrite is not offered on an SSD: wear levelling keeps old copies the program cannot reach. Use full-disk encryption or the drive's own sanitize command instead.
privacy-overwrite-unknown-media = Secure overwrite is not offered because the drive type is unknown; it is offered only on hard disks.

## Errors

privacy-error-unknown-item = The privacy item { $item } is not on this PC.
privacy-error-route-not-offered = That way of clearing is not offered for { $item }.
privacy-error-no-items = Choose at least one item first.
privacy-error-browser-running = Close { $browser ->
        [chrome] Google Chrome
        [edge] Microsoft Edge
       *[firefox] Mozilla Firefox
    } first: its files are in use while it runs.
privacy-error-profile-name = The browser profile folder "{ $name }" has a name Candor does not use for cleaning.
privacy-error-rule-missing = The built-in privacy rule { $rule } is missing or damaged; reinstall Candor.
privacy-error-rules = The built-in privacy rules could not be read; reinstall Candor.
privacy-error-plan-line-refused = The plan was refused because { $path } is not a whole cookie file of a chosen profile. Nothing was changed.
privacy-error-overwrite-not-offered = Secure overwrite is offered only on hard disks. On an SSD, wear levelling keeps old copies the program cannot reach; use full-disk encryption or the drive's own sanitize command instead.
privacy-error-protected = { $path } is in a protected area, so Candor does not change it.
privacy-error-excluded = { $path } is on your exclusion list, so Candor does not change it.
privacy-error-clock = The system clock could not be read, so no plan was built.
