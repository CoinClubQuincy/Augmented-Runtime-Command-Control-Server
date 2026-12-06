# Licensing

ARC is licensed under the **Common Public Attribution License, Version 1.0** (CPAL-1.0), with attribution required in Larger Works. The maintainer chose this license on 2026-12-06. The full text, with Exhibits A and B completed, is in [LICENSE](../../LICENSE); the short form is in [NOTICE](../../NOTICE).

CPAL-1.0 is an OSI-approved open source license. It is the Mozilla Public License 1.1 with two additions: an attribution term (section 14) and a network-use term (section 15).

## Attribution Information (Exhibit B)

| Field | Value |
| --- | --- |
| Attribution Copyright Notice | Copyright (c) 2026 R. Quincy Jones |
| Attribution Phrase | ARC — Originally developed by R. Quincy Jones. |
| Attribution URL | https://github.com/CoinClubQuincy/Augmented-Runtime-Command-Control-Server |
| Graphic Image | None |
| Display in Larger Works | Required |

The same values are in [`arc_cli/attribution.py`](../../arc_cli/attribution.py), and a test keeps them identical to LICENSE.

## What you must do

- **Keep the notices.** Do not remove or alter copyright notices, LICENSE, NOTICE or the attribution values. Distribute source under CPAL-1.0 and say where your changes are.
- **Show the attribution when your application launches.** If ARC, a modified version or a Larger Work that includes any of ARC's code has a graphical interface, it must display the Attribution Information prominently when it is launched or a session starts, for long enough to give reasonable notice. A splash screen, a notice at sign-in, an about screen shown at launch or a dedicated credit area all qualify. ARC's own desktop preview shows it in a footer that is visible from launch.
- **Give no less prominence than other credits.** If your application credits anyone else, ARC's attribution must be at least as prominent.
- **Larger Works are included.** A program that combines ARC code with code under other terms must still display the attribution. Only the ARC portions must be under CPAL-1.0; the rest of your program can keep its own license.
- **Network use counts as distribution.** If you make ARC or a modified version available for others to use, including as a hosted or networked service, you must make the source code of your modifications available under CPAL-1.0 (sections 3.1, 3.2 and 15).

Programs with no graphical interface, such as the `arc` command-line tool or a headless service, have no display obligation; the notice, source and network-use obligations still apply.

## What you may do

Use, modify and redistribute ARC, including commercially, under the terms above. The license includes a patent license from the Initial Developer and each Contributor for their contributions (section 2). There is no warranty. An open license does not certify that any capability is production-ready; see the [roadmap](ROADMAP.md) and [verification](VERIFICATION.md).

## Earlier Apache-2.0 versions

Versions up to and including commit `8c4713a` (2026-12-06) were published under the Apache License 2.0. A license already granted cannot be withdrawn, so copies of those versions remain under Apache-2.0. Everything after that commit is CPAL-1.0.

## Contributions

Contributions are accepted under CPAL-1.0. By contributing you confirm that you are entitled to license your contribution this way and that it may be distributed with the Attribution Information above. Contributors may add their names to the version-control history; Exhibit A names it as the list of Contributors.

## Third-party material

Dependencies installed separately (for example the desktop build tooling in `requirements-desktop-build.txt`), model weights, provider SDKs and any artifact acquired by the Library keep their own licenses. Check those terms before redistributing them alongside ARC.

## Sibling project

[NetRunner](https://github.com/CoinClubQuincy/Netrunner), the mobile and desktop client, is a fork of PhoneClaw. The PhoneClaw code keeps its Apache-2.0 license and authorship; NetRunner's own original files are CPAL-1.0 with the attribution "NetRunner — Developed by R. Quincy Jones." See that repository's LICENSING.md.
