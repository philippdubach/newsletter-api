# Listmonk overrides

`static/` overlays the templates built into Listmonk 6.2.0 and is installed at
`/etc/listmonk/static` on the production host. `listmonk.service` loads it with
`--static-dir`. Files not listed here keep the built-in version.

`subscriber-optin.html` links to `philippdubach.com/?confirm#<subscriber uuid>`.
The site posts that id to the Worker's `/api/confirm`, so the reader sees one
page and a plain fetch of the link confirms nothing. The `<title data-i18n>` tag
sets the subject. `optin.html` and `message.html` remain for links already sent.
The Worker also reads `message.html`: `/api/confirm` reports success only when
the page has the title "Confirmed" in an `h2`.

`templates/welcome.html` is the source of transactional template 5, "Welcome /
Thanks". It lives in the Listmonk database, not in the static folder, so install
it in the Listmonk admin under Campaigns > Templates and set the subject there.
The Worker fills `.Tx.Data.latest_newsletter_url` and `.Tx.Data.unsubscribe_url`.
Without the first, the link goes to the archive; without the second, the footer
has no unsubscribe link. Review the three linked posts from time to time.

Recheck these copies against upstream when upgrading Listmonk. `index.html` and
`optin.html` start from the upstream files. `optin.html` adds a redirect that
confirms in the browser, so the email button is the only click.
`message.html` then sends a confirmed reader to `philippdubach.com/#subscribed`,
where the site shows a notice. It matches the English title "Confirmed".
