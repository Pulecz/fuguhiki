This code base is an operating-system installer (D-084, D-190). It runs as root from a live image, partitions and
formats disks, writes the new system's configuration, and copies its own logs into the installed system. A fork of
it is upstream code, not the owner's: report what the code does, whoever wrote it. Besides the general review, check
each of these and name the ones you did not reach in `unexamined`:
- Command construction: every value that reaches a shell, `subprocess` or a `chroot` command (disk and partition
  names, mount points, user names, hostnames, package names, locale and keyboard names, values from a config file).
  A string joined into a command line, `shell=True`, or an argument that can start with `-` is a finding.
- Credentials and file modes: where passwords, disk encryption passphrases and keys are held, written, logged or
  passed on a command line (visible in `ps`); the modes and owners of every file written into the new system,
  above all those holding secrets, sudoers entries and keys.
- Logs: what the install log and any debug output carry (passwords, passphrases, tokens, the contents of a config
  or credentials file) and where they are copied: into the installed system, to a paste service, to the network.
- Configuration and plugins loaded from a URL or a file: what is fetched, over which scheme, whether it is checked
  before use, and whether a fetched value can choose a code path (a plugin that is imported and run, a field that
  becomes a command or a path).
- Untrusted text shown in the terminal interface: network names (SSIDs), disk models and serials, partition labels,
  mirror names. Markup or control sequences in them that the interface interprets are a finding.
