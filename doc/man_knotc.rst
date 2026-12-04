.. highlight:: none

``knotc`` – Knot DNS control utility
====================================

Synopsis
--------

:program:`knotc` [*config_option*] [*options*] [*action*]

Description
-----------

This program controls a running `knotd` process using a socket.

If an *action* is specified, it is performed and `knotc` exits, otherwise the program
is executed in the interactive mode.

Config options
..............

**-c**, **--config** *file*
  Use a textual configuration file (default is :file:`@config_dir@/knot.conf`).

**-C**, **--confdb** *directory*
  Use a binary configuration database directory (default is :file:`@storage_dir@/confdb`).
  The default configuration database, if exists, has a preference to the default
  configuration file.

Options
.......

**-m**, **--max-conf-size** *MiB*
  Set maximum size of the configuration database
  (default is @conf_mapsize@ MiB, maximum 10000 MiB).

**-s**, **--socket** *path*
  Use a control UNIX socket path (default is :file:`@run_dir@/knot.sock`).

**-t**, **--timeout** *seconds*
  Use a control timeout in seconds. Set to 0 for infinity (default is 60).
  The control socket operations are also subject to the :ref:`timeout<control_timeout>`
  parameter set on the server side in server's Control configuration section.
  If waiting for a control lock or zone event would prevent the socket from
  accepting another command (such as external validation approval), the server
  returns busy instead. A configuration commit that reloads zones can wait for
  local work such as signing, but not for a NOTIFY delivery or validation reply
  on the socket's dispatch path. A busy response during admission leaves the
  configuration transaction open. Release the conflicting operation and retry.

**-b**, **--blocking**
  Zone event trigger commands wait until the event is finished. Control timeout
  is set to infinity if not forced by explicit timeout specification. On server side,
  the configuration :ref:`control_timeout` still applies: once passed, an error is
  returned and the running events will continue running asynchronously.

**-e**, **--extended**
  Show extended output (even empty items in zone status).

**-f**, **--force**
  Forced operation. Overrides some checks.

**-x**, **--mono**
  Don't generate colorized output.

**-X**, **--color**
  Force colorized output in extended output or to a pipe.

**-v**, **--verbose**
  Enable debug output.

**-h**, **--help**
  Print the program help.

**-V**, **--version**
  Print the program version. The option **-VV** makes the program
  print the compile time configuration summary.

Actions
.......

.. _knotc_status:

**status** [*detail*]
  Check if the server is running. Details are **version** for the running
  server version, **workers** for the numbers of worker threads,
  **configure** for the configure summary, or **cert-key** for the
  public key pin of the currently used certificate.

.. _knotc_stop:

**stop**
  Stop the server if running.

.. _knotc_reload:

**reload**
  Reload the server configuration and modified zone files, and reopen the log files
  if they are configured. All open zone transactions will be aborted!

.. _knotc_stats:

**stats** [*module*\ [\ **.**\ *counter*\ ]]
  Show global statistics counter(s). To print also counters with value 0, use
  force option.

.. _knotc_zone-check:

**zone-check** [*zone*...]
  Test if the server can load the zone. Semantic checks are executed if enabled
  in the configuration. If invoked with the force option, an error is returned
  when semantic check warning appears. (*)

.. _knotc_zone-status:

**zone-status** [*zone*...] [*filter*]
  Show the zone status. Filters are **+role**, **+serial**, **+transaction**,
  **+events**, **+freeze**, and **+catalog**. Empty zone parameters are omitted,
  unless the **--extended** option is used. A single dash in the output represents
  an unset value. Automatic colorization can be overruled using the **--mono** and
  **--color** options.

  The color code is:
  *green* - zone acts as a master / *red* - zone acts as a slave,
  *bold font (highlited)* - zone is active / *normal* - zone is empty,
  *underscored* - zone is an interpreted catalog member.

.. _knotc_zone-reload:

**zone-reload** [*zone*...]
  Trigger a zone reload from a disk without checking its modification time. For
  secondary zone, the refresh event from primary server(s) is scheduled;
  for primary zone, the notify event to secondary server(s) is scheduled. An open
  zone transaction will be aborted! If invoked with the force option, also zone
  modules will be re-loaded, but blocking mode might not work reliably. (#)

.. _knotc_zone-refresh:

**zone-refresh** [*zone*...]
  Trigger a check for the zone serial on the zone's primary server. If
  the primary server has a newer zone, a transfer is scheduled. This command is
  valid for secondary zones. (#)

.. _knotc_zone-retransfer:

**zone-retransfer** [*zone*...] [**+fixfr**]
  Trigger a full (AXFR) zone transfer from the zone's primary server. The server
  doesn't check the serial of the primary server's zone. This command is valid
  for secondary zones. With **+fixfr**, the SOA serial on the secondary is updated
  according to the configured policy if the serial on the primary is decreased
  or unchanged. Moreover, the zone difference is computed so that outgoing
  IXFR is maintained. (#)

.. _knotc_zone-notify:

**zone-notify** [*zone*...]
  Trigger a NOTIFY message to all configured remotes. This can help in cases
  when previous NOTIFY had been lost or the secondary servers have been
  offline. A blocking request returns busy if waiting would prevent the control
  socket from accepting a validation reply, even after startup. During synchronous
  startup an admitted blocking request waits until the server starts answering.
  All zones in a blocking command share one timeout. After it expires, the server
  still queues delivery for remaining zones whose NOTIFY slot is free. (#)

.. _knotc_zone-flush:

**zone-flush** [*zone*...] [**+outdir** *directory*]
  Trigger a zone journal flush to the configured zone file. If zonefile
  synchronization is disabled, the force option must be used.
  During a reload, a non-blocking flush returns busy if the zone is being
  replaced or removed and is absent from the incoming configuration's explicit
  zone list. A catalog-only reload accepts a flush for a member it retains.
  If an output directory is specified, the current zone is immediately
  dumped (in the blocking mode) to a zone file in the specified directory. See
  :ref:`Notes<notes>` below about the directory permissions. (#)

.. _knotc_zone-backup:

**zone-backup** [*zone*...] **+backupdir** *directory* [*filter*...]
  Trigger a zone data and metadata backup to a specified directory.
  Available filters are **+zonefile**, **+journal**, **+timers**, **+kaspdb**,
  **+keysonly**, **+catalog**, **+quic**, and their negative counterparts
  **+nozonefile**, **+nojournal**, **+notimers**, **+nokaspdb**, **+nokeysonly**,
  **+nocatalog**, and **+noquic**. With these filters set, zone contents,
  zone's journal, zone-related timers, zone-related data in the KASP database
  together with keys (or keys without the KASP database), zone's catalog,
  and the server QUIC key and certificate, respectively, are backed up,
  or omitted from the backup. By default, filters **+zonefile**, **+timers**,
  **+kaspdb**, **+catalog**, **+quic**, **+nojournal**, and **+nokeysonly**
  are set for backup. The same defaults are set for restore, with the only
  difference being **+noquic**. Setting a filter for an item doesn't change the
  default settings for other items. The only exception is **+keysonly**, which
  disables all other filters by default, but they can still be turned on
  explicitly. If zone flushing is disabled, the original zone file is backed
  up instead of writing out zone contents to a file. When backing-up a catalog
  zone, it is recommended to prevent ongoing changes to it by use of
  **zone-freeze**. The force option allows an already existing backupdir to
  be overwritten. See :ref:`Notes<notes>` below about the directory permissions.
  (#)

.. _knotc_zone-restore:

**zone-restore** [*zone*...] **+backupdir** *directory* [*filter*...]
  Trigger a zone data and metadata restore from a specified backup directory.
  Optional filters are equivalent to the same filters of **zone-backup**.
  When **+keysonly** is combined with **+zonefile**, the keys are copied first.
  If signing the currently served zone with those keys fails, a blocking restore
  reports the error and stops before replacing the file. A non-blocking restore
  logs the signing error and continues with the file restore.
  Restore from backups created by Knot DNS releases prior to 3.1 is possible
  with the force option. See :ref:`Notes<notes>` below about the directory
  permissions. (#)

.. _knotc_zone-sign:

**zone-sign** [*zone*...]
  Trigger a DNSSEC re-sign of the zone. Existing signatures will be dropped.
  This command is valid for zones with DNSSEC signing enabled. (#)

.. _knotc_zone-validate:

**zone-validate** [*zone*...]
  Trigger a DNSSEC validation of the zone. If the validation fails and the
  zone is secondary, the zone expires immediately! A nonblocking request can
  return busy during a reload. If a validation was already queued, it follows
  the zone to its replacement. (#)

.. _knotc_zone-keys-load:

**zone-keys-load** [*zone*...]
  Trigger a load of DNSSEC keys and other signing material from KASP database
  (which might have been altered manually). If suitable, re-sign the zone
  afterwards (keeping valid signatures intact). (#)

.. _knotc_zone-key-rollover:

**zone-key-rollover** *zone* *key_type*
  Trigger immediate key rollover. Publish new key and start a key rollover,
  even when the key has a lifetime to go. Key type can be **ksk** (also for CSK)
  or **zsk**. This command is valid for zones with DNSSEC signing and automatic
  key management enabled. Note that complete key rollover consists of several steps
  and the blocking mode relates to the initial one only! (#)

.. _knotc_zone-ksk-submitted:

**zone-ksk-submitted** *zone*... [**+ttl** *seconds*]
  Use when the zone's KSK rollover is in submission phase. By calling this command
  the user confirms manually that the parent zone contains DS record for the new
  KSK in submission phase and the old KSK can be retired. The optional **+ttl**
  parameter specifies the parent DS's TTL and possibly other delays, with the
  effect that the removal of old KSK is postponed by this number of seconds. (#)

.. _knotc_zone-freeze:

**zone-freeze** [*zone*...]
  Trigger a zone freeze. All running events will be finished and all new and pending
  (planned) zone-changing events (load, refresh, update, flush, and DNSSEC signing)
  will be held up until the zone is thawed. Up to 8 (this limit is hardcoded) DDNS
  updates per zone will be queued, subsequent updates will be refused. Zone
  freeze state does not persist across server restarts! (#)

.. _knotc_zone-thaw:

**zone-thaw** [*zone*...]
  Trigger dismissal of zone freeze. (#)

.. _knotc_zone-xfr-freeze:

**zone-xfr-freeze** [*zone*...]
  Temporarily disable outgoing AXFR/IXFR for the zone(s). Zone transfer freeze
  state persists across server restarts. (#)

.. _knotc_zone-xfr-thaw:

**zone-xfr-thaw** [*zone*...]
  Dismiss outgoing XFR freeze. (#)

.. _knotc_zone-read:

**zone-read** *zone* [*owner* [*type*]]
  Get zone data that are currently being presented.

.. _knotc_zone-begin:

**zone-begin** *zone*... [**+benevolent**]
  Begin a zone transaction. If **+benevolent** is used, the transaction will
  be committed even if it contains removals of non-existent records or additions
  of existing records. A pending restore or a blocking backup or purge prevents
  opening a transaction on its target zone until the event finishes, even if
  the control command times out first. Transactions on other zones can continue.
  A catalog-only reload permits transactions on zones it retains in place.
  If a reload is replacing the zone, retry **zone-begin** after it finishes.

.. _knotc_zone-commit:

**zone-commit** *zone*...
  Commit the zone transaction. A catalog-only reload permits commits on zones
  it retains in place. If a reload is replacing the zone, an ordinary commit
  returns busy without applying the staged edits. Abort the transaction
  or reapply the edits in a new transaction after replacement. Approval of a
  pending external validation is still accepted.

.. _knotc_zone-abort:

**zone-abort** *zone*...
  Abort the zone transaction. All changes are discarded.

.. _knotc_zone-diff:

**zone-diff** *zone*
  Get zone changes within the transaction.

.. _knotc_zone-get:

**zone-get** *zone* [*owner* [*type*]]
  Get zone data within the transaction.

.. _knotc_zone-set:

**zone-set** *zone* *owner* [*ttl*] *type* *rdata*
  Add zone record within the transaction. The first record in a rrset
  requires a ttl value specified.

.. _knotc_zone-unset:

**zone-unset** *zone* *owner* [*type* [*rdata*]]
  Remove zone data within the transaction.

.. _knotc_zone-purge:

**zone-purge** *zone*... [**+orphan**] [*filter*...]
  Purge zone data, zone file, journal, timers, and/or KASP data of specified zones.
  Available filters are **+expire**, **+zonefile**, **+journal**, **+timers**,
  **+keys**, **+kaspdb**, and **+catalog**. If no filter is specified, all filters
  are enabled, except for **+keys**, which must be listed explicitly. If the zone is
  no longer configured, add **+orphan** parameter (zone file cannot be purged in this
  case). When purging orphans, always check the server log for possible errors. For proper
  operation, it's necessary to prevent ongoing changes to the zone and triggering of zone
  related events during purge; use of **zone-freeze** is advisable. This command always
  requires the force option. (#)

.. _knotc_zone-stats:

**zone-stats** *zone* [*module*\ [\ **.**\ *counter*\ ]]
  Show zone statistics counter(s). To print also counters with value 0, use
  force option.

.. _knotc_zone-serial-set:

**zone-serial-set** *zone* [[**+**]\ *serial*]
  Set the zone SOA serial to the specified value. If the argument is prefixed with
  **+**, the serial is incremented by that value (the special constant **MAX**
  can be used to increment by the maximum allowed value 2147483647).
  If the zone transaction is open, both reading and writing of the SOA serial
  occur within that transaction. Otherwise, a short-lived transaction
  is created and committed solely for setting the new SOA serial.
  If no argument is specified, the current zone SOA serial is returned.

.. _knotc_conf-init:

**conf-init**
  Initialize the configuration database. If the database doesn't exist yet,
  execute this command as an intended user to ensure the server is permitted
  to access the database (e.g. *sudo -u knot knotc conf-init*). (*)

.. _knotc_conf-check:

**conf-check**
  Check the server configuration. (*)

.. _knotc_conf-import:

**conf-import** *filename* [**+nopurge**]
  Import a configuration file into the configuration database. If the database
  doesn't exist yet, execute this command as an intended user to ensure the server
  is permitted to access the database (e.g. *sudo -u knot knotc conf-import ...*).
  An optional filter **+nopurge** prevents possibly existing configuration
  database from purging before the import itself.
  Also ensure the server is not using the configuration database at the same time! (*)

.. _knotc_conf-export:

**conf-export** [*filename*] [**+schema**]
  Export the configuration database (or JSON schema) into a file or stdout. (*)

.. _knotc_conf-list:

**conf-list** [*item*]
  List the configuration database sections or section items.

.. _knotc_conf-read:

**conf-read** [*item*]
  Read the item from the active configuration database.

.. _knotc_conf-begin:

**conf-begin**
  Begin a writing configuration database transaction. Only one transaction
  can be opened at a time. If the control socket would be unable to accept
  other commands while waiting for the required locks, **conf-begin** returns
  busy instead. Retry after the conflicting operation finishes.

.. _knotc_conf-commit:

**conf-commit**
  Commit the configuration database transaction.

.. _knotc_conf-abort:

**conf-abort**
  Rollback the configuration database transaction.

.. _knotc_conf-diff:

**conf-diff** [*item*]
  Get the item difference in the transaction.

.. _knotc_conf-get:

**conf-get** [*item*]
  Get the item data from the transaction.

.. _knotc_conf-set:

**conf-set** *item* [*data*...]
  Set the item data in the transaction.

.. _knotc_conf-unset:

**conf-unset** [*item*] [*data*...]
  Unset the item data in the transaction.

.. _notes:

Notes
.....

Empty or **--** *zone* parameter means all zones or all zones with a transaction.

Use **@** *owner* to denote the zone name.

Type *item* parameter in the form of *section*\ [**[**\ *id*\ **]**\ ][**.**\ *name*].

(*) indicates a local operation which requires a configuration.

(\#) indicates an optionally blocking operation.

The **-b** and **-f** options can be placed right after the command name.

Responses returned by `knotc` commands depend on the mode:

- In the blocking mode, `knotc` reports if an error occurred during processing
  of the command by the server. If an error is reported, a more detailed information
  about the failure can usually be found in the server log.

- In the non-blocking (default) mode, `knotc` doesn't report processing errors.
  The `OK` response to triggering commands means that the command has been successfully
  sent to the server. To verify if the operation succeeded, it's necessary to
  check the server log. Non-blocking **zone-reload**, **zone-sign**, **zone-keys-load**,
  and **zone-key-rollover** return busy if a reload is replacing or removing the
  target zone. A catalog-only reload queues these requests for zones it retains
  and runs them when scheduling resumes. **zone-refresh**, **zone-retransfer**,
  **zone-notify**, **zone-freeze**, and **zone-thaw** can follow the replacement of an explicitly configured zone;
  like **zone-flush**, they return busy when the zone is being removed or replaced
  and its membership is not confirmed by the incoming configuration.

Actions **zone-flush**, **zone-backup**, and **zone-restore** are carried out by
the `knotd` process. The directory specified must be accessible to the user account
that `knotd` runs under and if the directory already exists, its permissions must be
appropriate for that user account.

Interactive mode
................

The utility provides interactive mode with basic line editing functionality,
command completion, and command history.

Interactive mode behavior can be customized in `~/.editrc`. Refer to
:manpage:`editrc(5)` for details.

Command history is saved in `~/.knotc_history`.

Exit values
-----------

Exit status of 0 means successful operation. Any other exit status indicates
an error.

Examples
--------

Reload the whole server configuration
.....................................

::

  $ knotc reload

Flush the example.com and example.org zones
...........................................

::

  $ knotc zone-flush example.com example.org

Get the current server configuration
....................................

::

  $ knotc conf-read server

Get the list of the current zones
.................................

::

  $ knotc conf-read zone.domain

Get the primary servers for the example.com zone
................................................

::

  $ knotc conf-read 'zone[example.com].master'

Add example.org zone with a zonefile location
.............................................

::

  $ knotc conf-begin
  $ knotc conf-set 'zone[example.org]'
  $ knotc conf-set 'zone[example.org].file' '/var/zones/example.org.zone'
  $ knotc conf-commit

Get the SOA record for each configured zone
...........................................

::

  $ knotc zone-read -- @ SOA

See Also
--------

:manpage:`knotd(8)`, :manpage:`knot.conf(5)`, :manpage:`editrc(5)`.
