This code base belongs to a Linux distribution (D-266): the tools its packagers build, sign and release packages with, or
the setup of the servers they do it on. It is upstream code, not the owner's, and its maintainers get many reports. A
finding they can refute by reading two more files costs them time: before you report, read the caller, the check that
comes before and the place where the value is used, and say in `explanation` what an attacker has to hold already and what
they gain by it. Besides the general review, check each of these and name the ones you did not reach in `unexamined`:
- Who controls each input: a PKGBUILD or .SRCINFO somebody else wrote, a built package file and its .PKGINFO, .BUILDINFO
  and .MTREE, the reply of a web API or a mirror, a git remote and its tags, file names in a shared directory, the
  environment and configuration of the calling user, another user of the same build server.
- What crosses into root: a script that starts itself again with sudo, the variables it lets through, paths and names
  from the caller that root then writes, removes, mounts or changes the owner of, a file that root sources.
- The container as a boundary: what a build inside it can write that a process outside reads, runs, moves or signs
  afterwards; directories and sockets bound into it; what stays in a copy that the next build uses.
- Shared places: temp files and lock files with names that can be guessed, a directory that several users write to, a check
  of a path and a later use of it, links that are followed.
- Text that becomes code or an option: an array expansion without `--` before names, `eval`, `source`, `printf` with a
  format from outside, arithmetic on a value from outside, a pattern on the right side of `==` in `[[ ]]`, a value sent to
  a remote shell over ssh.
- Tokens and keys: where an access token, a signing key or an agent socket is kept, passed on a command line, logged, sent
  to a host that was not meant, or left readable for others.
- What is released: a version, tag, checksum or signature that is taken from the thing it should prove; a step that goes on
  after a check could not run.
- In the setup of a server: a secret in a file or a unit that other accounts can read, a location or a header that a request
  reaches past the login or the rate limit, a service that runs as root without need, a sudoers line or a forced ssh
  command that allows more than its name says, a download that is run without a check.
