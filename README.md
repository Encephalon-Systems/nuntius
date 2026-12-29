# Nuntius

*Nuntius*, Latin for "messenger": an HTTPS client in Ada, on
[Sigillum](https://github.com/Encephalon-Systems/sigillum)'s TLS 1.3.
No C library does its work: not curl, not OpenSSL. The name lookup and
the sockets are the system's (through GNAT.Sockets); everything after is
Ada.

> [!WARNING]
> **Nuntius's security is Sigillum's, and Sigillum has not been reviewed
> by anyone outside this project.** Do not use Nuntius for anything whose
> secrecy or integrity matters (passwords, payments, private data) until
> it has been. See [Sigillum's warning](https://github.com/Encephalon-Systems/sigillum#sigillum).
> Fetching public pictures for a reader, as Lector does, is the use it is
> meant for today.

```ada
with Nuntius.Client; use Nuntius.Client;
...
   Answer : Result;
begin
   Get_To_File ("https://example.org/picture.jpg", "/tmp/picture.jpg",
                Max_Bytes => 64 * 1024 * 1024, Seconds => 30.0, Answer => Answer);
   if Answer.What = Fetched then ...
```

The file is written aside and renamed when whole, so a half file is
never read. `Get` fetches into memory instead (`Data`, freed by the
caller): Lector and Scriptor (in
[Libellus](https://github.com/Encephalon-Systems/libellus)) fetch web
pictures that way and decode them there, as a browser does, writing
nothing to the disk.

## What it does, and refuses

| Package | What | Standard |
|---|---|---|
| `Nuntius.URLs` | addresses: `https:` only, read strictly | RFC 3986 |
| `Nuntius.HTTP` | HTTP/1.1 answers, read in pieces: by length, chunked, or until the close | RFC 9112 |
| `Nuntius.Client` | the fetch: lookup, connection, handshake, request, redirects, time limit | |

- **HTTPS only.** An `http:` address, or a redirect to one, is refused,
  never followed. At most five redirects.
- **Certificates** are checked against the system's trusted roots
  (Debian, Arch and Manjaro, Fedora, Alpine and the BSDs, openSUSE
  bundles), for the host asked for, by Sigillum.
- **Addresses** with a user name or password, an IP address in place of
  a name, or characters a host name cannot have are refused. An
  international name comes in its `xn--` form.
- **Answers that could be read two ways are refused**: two different
  lengths, a length beside chunking, folded headers, any transfer coding
  but chunked (Nuntius asks for none), a status line not HTTP/1.x.
- **Limits**: 64 KB of headers, the body size the caller gives, the time
  the caller gives for the whole fetch (redirects included).
- **A body read until the close counts only if the server said
  close_notify**: an attacker can cut a connection, but cannot forge
  that.
- **What is sent**: the request, `User-Agent: Nuntius/0.1` (the same
  for everyone), and nothing else: no cookies, no referrer.

Not yet: HTTP/2, a connection kept for several requests, compressed
answers, proxies, IPv6 literals.

## Tests

```sh
NUNTIUS_CONTRACTS=on gprbuild -P tests/nuntius_tests.gpr
bin/tests-contracts-on/test_nuntius        # offline: addresses and answers
bin/tests-contracts-on/nuntius_get URL FILE
```

The offline tests feed each answer whole, a byte at a time, cut in two at
every place, and into outputs one and two bytes wide: every way must
agree. Made-to-break versions of the reader (each refusal removed in
turn) each fail them.

## Proof

`Nuntius.URLs` and `Nuntius.HTTP`, the parts that read what the network
sends, are written in SPARK and proved free of run-time errors: no
index out of range, no overflow, no loop that cannot end, whatever an
address or a server sends. `Nuntius.Client` (sockets, files, the heap)
is ordinary Ada.

| Unit | Checks | Open |
|---|---|---|
| `Nuntius.URLs`, `Nuntius.HTTP` | 169 run-time, 7 contracts, 10 initialisation | 0 |

```sh
gnatprove -P nuntius.gpr -j8 --level=2 --timeout=40 -u nuntius-urls.adb nuntius-http.adb
```

## Licence

MIT. See `LICENSE`.
