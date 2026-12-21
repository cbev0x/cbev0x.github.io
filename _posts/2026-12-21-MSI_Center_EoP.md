---
title: "Loopback to SYSTEM: An Unauthenticated Command Service in MSI Center"
date: 2026-12-21
categories: [Personal, Research]
tags: [Windows, EoP, Research]
published: true
---

MSI Center installs a background service that runs as `NT AUTHORITY\SYSTEM`. That service spins up a worker process, also SYSTEM, which opens a command interface on a loopback TCP socket. Any local process can connect to it. The service does not verify the identity, the integrity level, or really anything at all about the process on the other end of the socket. The one gate it does apply is a fixed constant that ships compiled into the product and is identical on every install, and the older of the two accepted message formats does not even require that.

Once you can send commands to a SYSTEM process that does not care who you are, you go looking for a command that does something useful. One of the plugin commands performs a file move in SYSTEM context, builds the destination path by concatenating attacker-controlled text onto a fixed directory, and never canonicalizes or validates the result. Feed it a destination that climbs back out of the intended directory and you have an unprivileged user directing a SYSTEM process to drop a file anywhere on the volume. That is a textbook local privilege escalation, and the file-write primitive turns into SYSTEM code execution without much ceremony.

No network position is required, and no privileges beyond a normal interactive logon, since the caller can even be running at low integrity or inside an AppContainer, which makes this as interesting as a sandbox escape as it is a plain standard-user escalation.

## What MSI Center runs as SYSTEM

The relevant pieces, by their on-disk and runtime names:

- `MSI_Center_Service`, the Windows service, whose service binary runs as LocalSystem and starts automatically at boot.
- A worker process the service launches, which also runs as `NT AUTHORITY\SYSTEM`.

The worker is the interesting one, since it hosts the command interface and ultimately performs the privileged file operations described below. From the point of view of an attacker sitting in a normal user session, it is simply a SYSTEM process that is always running and listening for work.

![Figure 1: The MSI Center service model and the loopback command interface crossing the user-to-SYSTEM boundary](/assets/img/2026-12-21-MSI-EoP/fig_1.png)

> *Figure 1. The service runs as SYSTEM and starts automatically. Its worker process exposes a command interface on a loopback socket. The dashed line is the privilege boundary that the socket quietly straddles.*

## Root cause one: a command service that never asks who is calling

The SYSTEM worker binds a listener to the loopback address and accepts connections from local processes. The port is dynamic and is published locally at service start, so a caller can discover it. (How it is published is one of the details I am holding until there is a patch.)

The accept-and-read path performs no authentication and no authorization of the connecting process. There is no check of the caller's token, no check of its integrity level, no attempt to confirm it is an administrator or an MSI-signed process or anything else. The only validation applied to an incoming message is a comparison against a fixed sixteen-byte constant that is compiled into the product and identical on every installation, and the legacy message format does not require that constant at all. In other words, the "secret" is not a secret, and there is a path that does not even ask for it.

Message routing is driven entirely by two attacker-supplied values: a numeric destination identifier that selects which plugin or handler receives the message, and a data payload that the selected handler interprets. Both come straight off the wire, from whoever connected.

What makes this worse is that the product already ships helper routines for checking whether a caller is an administrator. They exist in the code and are simply never invoked on this path, so the capability to do the right thing is present and the command service just chooses not to use it.

Because the transport is a loopback TCP socket, it carries no security descriptor and no DACL, and it sits below any mandatory integrity policy that would otherwise gate access. The operating system does not restrict which local principal may connect, and there is no application-layer check to compensate. The result is a SYSTEM command interface reachable by literally any local code.

## Root cause two: a file move as SYSTEM with no path validation

Having an unauthenticated line to a SYSTEM process is the door. The file-write primitive is the room on the other side of it.

One of the plugin command handlers performs a file move in SYSTEM context. Conceptually, it does this:

```text
File.Move(attackerSource, installRoot + "\<fixed plugin subdirectory>\" + attackerDestination)
```

The handler reads the payload as a string, splits it into a source and a destination, and moves the source file to the destination. The source is whatever the attacker supplies before a delimiter and the destination is whatever comes after it, so both ends of the move are fully attacker-controlled.

The destination is concatenated onto a fixed directory under the install root with no canonicalization and no traversal check. A destination that contains parent-directory sequences walks straight up out of the intended directory and resolves to any path on the volume. Supply enough of them to exceed the depth of the install path and you land at the drive root, then descend wherever you like. The only precondition the handler actually enforces is that the source file exists, which is trivial to satisfy with any file the attacker owns.

So the primitive is: an unprivileged user asks the SYSTEM service to move a file the user controls to an arbitrary absolute path the user chooses, and the service does it as SYSTEM.

![Figure 2: Attacker-controlled destination escapes the intended plugin directory and resolves to an arbitrary path on the volume](/assets/img/2026-12-21-MSI-EoP/fig_2.png)

> *Figure 2. The destination string is joined onto a fixed directory with no normalization. Parent-directory sequences escape that directory and resolve anywhere on the volume. The exact directory and payload are withheld pending disclosure.*

One behavioral detail matters for how the primitive is used. The underlying operation is a move, and on the .NET Framework a move does not overwrite an existing file. So the practical vector is placing a *new* file in a location that does not already contain one, rather than replacing a file that is already there. That shapes which escalation techniques apply, as described below.

## Crossing the privilege boundary, and why a sandbox does not save you

I think it's worth being accurate about the boundary being crossed, because "a program wrote a file" is not by itself a vulnerability.

A standard user cannot create a file in protected locations such as the Windows directory, and a direct attempt is denied, but the SYSTEM service can, and through the command interface it will do so on behalf of a caller who could never have done it themselves. That gap, the caller cannot perform the write directly but can induce SYSTEM to perform it for them, is the privilege boundary. The service performs a privileged action on an attacker-chosen target with no check that the attacker is entitled to it.

The reachability point deserves emphasis, because the listener is a loopback socket with no security descriptor and no integrity gate; the caller does not even need to be a normal medium-integrity user. Code running at low integrity, or inside an AppContainer, can open a loopback connection just the same. That turns this into a candidate sandbox escape toward SYSTEM, not only a standard-user escalation. A compromised sandboxed application on a machine with MSI Center installed has a direct line to a SYSTEM file-write primitive.

## From one file write to SYSTEM code execution

An arbitrary file write as SYSTEM is a well-understood stepping stone to SYSTEM code execution. The classic routes:

- **Phantom or search-order library placement.** Drop a library into a directory that a SYSTEM process searches but does not already populate. When that process next resolves the import, it loads attacker code as SYSTEM. The move-not-overwrite behavior fits this nicely, since the target slot is empty by definition.
- **Per-machine automatic start locations.** Place a file in a machine-scoped location that is executed automatically under a privileged context.

Both convert "I can create one file of my choosing at a path of my choosing, as SYSTEM" into "my code runs as SYSTEM." I am not publishing a specific chain here, for the same reason I am redacting the rest, but the primitive is general and the techniques are not novel.

![Figure 3: An arbitrary file-write primitive in SYSTEM context converts to SYSTEM code execution](/assets/img/2026-12-21-MSI-EoP/fig_3.png)

> *Figure 3. The write primitive is the pivot. Placing a new file in a SYSTEM-searched library directory or a per-machine autostart location yields SYSTEM code execution.*

## The same missing check, three more ways

The arbitrary file write is the primary finding, and it is the one that needs nothing but unprivileged local access. But the missing caller authentication from root cause one is a surface, not a single bug. Reachable by any local user through the same unauthenticated interface:

1. **A reboot command.** One command causes an immediate, SYSTEM-initiated system reboot. By itself that is a denial of service any local user can trigger at will.
2. **A pre-verification copy into SYSTEM temp.** One command copies an attacker-specified file into the service's temporary directory, in SYSTEM context, before any verification. That is an arbitrary-content write to a fixed SYSTEM-owned path.
3. **An unsigned-updater download and execute.** One plugin command downloads an updater from the product's update host and runs it in SYSTEM context without verifying the code signature of the downloaded file. This one is exploitable to SYSTEM code execution by anyone who can influence the update channel (on-path interception, DNS redirection, or a certificate the host will trust for the update domain). I am treating it as a secondary issue precisely because it carries that extra precondition. The arbitrary file write is the one that needs no network position at all.

I'm only describing these by behavior and deliberately not publishing the command identifiers or payloads.

## What I am holding back

To keep this on the right side of coordinated disclosure, the following are withheld until a fix ships:

- How the loopback port is discovered.
- The message framing, including both accepted formats and the fixed constant.
- The numeric destination identifiers and command tags used for routing.
- The literal install-relative directory the vulnerable handler writes into.
- The exact delimiter and traversal payload.
- The internal names of the commands discussed in the previous section.

None of that is needed to understand the finding. All of it would shorten the distance to a working exploit against unpatched machines, so it waits.

## Remediation

Recommendations sent to the vendor, in priority order:

1. **Authenticate and authorize the caller** of the command service instead of relying on a shared constant. Restrict the endpoint with a DACL, verify the identity or integrity level of the connecting process, or move to an IPC mechanism that enforces an access-control list. The product already contains administrator-check helpers; this path needs to actually call them.
2. **Canonicalize and validate every path** received over the service. Reject parent-directory sequences and absolute paths, resolve the final path, and confirm it still sits inside the intended directory before acting on it.
3. **Operate with least privilege.** Perform file operations while impersonating the requesting user, or from a lower-privileged context, rather than as SYSTEM on attacker-controlled paths.
4. **Verify signatures before executing downloaded code,** and pin or otherwise validate the update channel.

Any one of the first two would break the primary chain. Doing both, and treating the command interface as the security boundary it actually is, closes the surface rather than one bug on it.

## Closing thoughts

The sort of frustrating thing about this one is how close the code already is to being correct. The administrator-check helpers are right there in the binary, written by someone and then never called, while a sixteen-byte constant got treated as if it were authentication. Pair that with a handler that trusts a caller-supplied path, run the whole thing as SYSTEM, and expose it on a socket with no access control, and you have walked an unprivileged user all the way to SYSTEM through a background service most people forget is even running.

Loopback is not a security boundary, a shared constant is not authentication, and a SYSTEM process that will move your file wherever you point it was never going to end well.

Analysis and proof of concept were carried out in an isolated lab against a researcher-owned installation. The marker file used in the demonstration is benign and records only that the write occurred.
