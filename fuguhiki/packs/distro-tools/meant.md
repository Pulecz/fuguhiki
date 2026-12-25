Meant to be so, and no finding by itself: makepkg runs the code of a PKGBUILD as the calling user, a packager builds what
they chose to build, members of the packager group can become root on a build server through these tools where the setup
says so, and a server's address or a user name is public in this repository. It is a finding when the code gives that power
to somebody else, or at a moment when the user did not ask for a build (a clone, a search, a version check, a completion).
It is a finding too when root runs a file that the calling user can write, such as a settings file that is read with `source`:
the user may become root on purpose, but not every program that runs in their account.
