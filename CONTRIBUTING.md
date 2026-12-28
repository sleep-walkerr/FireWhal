# Contributing to FireWhal

Bug reports, ideas and pull requests are welcome. For anything larger than a
small fix, please open an issue first so we can agree on the approach.

## Before your first pull request

FireWhal is open source under the GNU AGPL, version 3. The author also offers
separate commercial licenses. That only works with permission for all of the
code, so every contributor agrees to the
[Contributor License Agreement](./CLA.md) once.

You keep the copyright to your work. To agree, add this line to the description
of your first pull request:

> I have read CLA.md and I agree to it for this and my future contributions to FireWhal.

Pull requests from people who have not agreed cannot be merged.

## Source files

Start every new Rust file with the same two lines as the existing files (the
license identifier and the copyright line). In `firewhal-kernel-ebpf` and
`firewhal-kernel-common` the identifier is `GPL-2.0-only OR AGPL-3.0-only`,
everywhere else `AGPL-3.0-only`. You may add your own copyright line below.

If you include code written by someone else, say so in the pull request and
name its license.
