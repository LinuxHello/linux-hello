---
type: guide
subject: The file in which Linux Hello keeps the passkeys that can be copied to another computer - how to set it up, how to open it in KeePassXC, how to back it up, and what can go wrong
artifact: guide
status: draft
owner: "@atterdag"
concepts: [passkey, keepassxc, portable-passkey, pin, tpm, backup]
tags: [guide]
sources: ["https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0035-portable-passkeys-in-a-separate-database.md", "https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0021-pin-transport.md", "https://github.com/LinuxHello/linux-hello-architecture/blob/main/spikes/0598-separate-passkey-database.md"]
date: 2026-12-23
---

# Your passkey file

A *passkey* is a key that signs you in to a website without a password. Linux Hello knows two kinds. One kind is locked into this computer and can never leave it. The other kind is *portable*: you can copy it to another computer. This guide is about the file that holds the portable ones. After reading it you can set the file up, open it in the password manager KeePassXC, back it up, and avoid the one situation in which KeePassXC can lose a passkey.

**What works today.** You can set the file up, and Linux Hello then keeps its password. Linux Hello can sign in to a website with a passkey from the file if your policy sends that website to KeePassXC (`provider = "keepassxc"`, see [Policy semantics](architecture/policy-semantics.md)). This is tested in parts, but not yet with a real browser. Linux Hello cannot **make** a passkey in the file yet ([issue 711](https://github.com/LinuxHello/linux-hello/issues/711)): make it in KeePassXC. If the file has several passkeys for one website, Linux Hello signs in only when the website says which one it wants ([issue 708](https://github.com/LinuxHello/linux-hello/issues/708)). Everything the set-up needs comes with the [prototype installer](prototype.md).

## What the file is

The file is `~/.local/share/linuxhello/passkeys.kdbx` in your home directory. It is an ordinary database of [KeePassXC](https://keepassxc.org), a password manager that keeps everything in one encrypted file. It is separate from the database in which you may keep your passwords, and it may hold nothing but passkeys. Linux Hello refuses to use it if it finds anything else in it, so that Linux Hello never holds the key to your passwords ([ADR-0035](https://github.com/LinuxHello/linux-hello-architecture/blob/main/adr/0035-portable-passkeys-in-a-separate-database.md)).

The file has a password of its own, which you choose. You type it once. The Trusted Platform Module (TPM), a chip in the computer that keeps keys so that no program can copy them, then locks that password away and gives it back only when you prove who you are with your Linux Hello PIN, or with a fingerprint or your face while the computer is unlocked.

## Set it up

You need a Linux Hello PIN first. If you have none, run `linuxhello-ctl pin set`. Then run:

```sh
linuxhello-ctl passkey-file
```

You can do the same in System Settings, on the Linux Hello page, under "Passkeys you can copy". The command asks for your PIN and then for the password of the file. If there is no file yet, it asks for the new password twice and makes the file. If there is one, for example because you copied it from another computer, the password has to be the one that opens it. The command leaves an existing file as it is.

Choose a long password and keep it somewhere safe, for example in the database that holds your other passwords. The file needs it on every other computer, and here after a reset. Your PIN cannot replace it. It may have up to 128 bytes, which is 128 plain letters and digits; an accented letter counts as two.

| The command says | What it means |
| :-- | :-- |
| `The PIN is wrong.` | Nothing was changed. The try counts, as at a sign-in, and too many of them lock the PIN for a while. |
| `The passkey file was not set up. Your PIN was right, …` | The password does not open the file, the file holds something besides passkeys, or the program that opens it did not run. An administrator can read which in the system journal, the log of all system services, with the command it names. |
| `This account has no PIN yet.` | Run `linuxhello-ctl pin set` first. |

## Use the file in KeePassXC as well

You can open the file in KeePassXC with **Database → Open Database** and the password you chose. KeePassXC's browser extension normally looks only in the database whose tab is in front. If your passwords are in another database, turn on **Search in all opened databases for matching credentials** in KeePassXC's settings, under **Browser Integration**, or the extension will not find the passkeys in this file.

Do not put passwords or notes into the file. Linux Hello then stops using it until they are removed.

## Do not register two passkeys at the same moment

KeePassXC up to version 2.8.0 can lose a passkey. If the file changes while KeePassXC's window for registering a passkey is open, KeePassXC tells the website that the passkey was saved, but it is not in the file. You could then be locked out of an account that has no other way in.

So finish one registration before you start another: do not register a passkey in KeePassXC while Linux Hello, or a program that synchronises the file, is writing to it. Linux Hello writes to the file only when a passkey is made or deleted, never when you sign in. KeePassXC has fixed this in its development code, and the fix is planned for version 2.8.1; we have read that fix but not tried it ([spike 0598](https://github.com/LinuxHello/linux-hello-architecture/blob/main/spikes/0598-separate-passkey-database.md)).

## Back it up and copy it

The passkeys in the file exist nowhere else, so include it in your backup. To use them on another computer, copy the file to the same place there and run `linuxhello-ctl passkey-file` on that computer. Anyone who gets a copy can try to guess its password for as long as they like. That is why the password should be long.

## What a new PIN and a reset do

A new PIN changes nothing: Linux Hello can still open the file. A reset of Linux Hello, which you need after a forgotten PIN, deletes the locked-away password but never the file. Set a new PIN, run `linuxhello-ctl passkey-file` again and type the password of the file.
