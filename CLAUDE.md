# Net::SSH::Perl

An SSH client in Perl, for protocols 1 and 2. brian d foy maintains it.
Benjamin Trott wrote it, and Lance Kinley added most of the modern
ciphers, MACs, key exchange and key types.

This file is for work in the repository. `MANIFEST.SKIP` keeps it out of
the distribution.

## Layout

* `lib/Net/SSH/Perl.pm` has `$VERSION`, the constructor and the main docs.
* Under `lib/Net/SSH/Perl/`:
  * `SSH1.pm` and `SSH2.pm` are the two protocols. The object is reblessed
    into one of them after the version exchange.
  * `Packet.pm` and `Buffer.pm` are the wire format.
  * `Kex.pm`, `Cipher.pm`, `Mac.pm`, `Comp.pm`, `Key.pm` and `Auth.pm` load
    the classes in the directories with the same names.
  * `ChannelMgr.pm` and `Channel.pm` do SSH2 channels.
  * `Constants.pm` has the default and the supported algorithm lists.
* `Perl.xs`, `typemap`, `lib/Net/SSH/Perl/Cipher/ChachaPoly.xs`,
  `lib/Net/SSH/Perl/Key/Ed25519.xs` and `src/` are the C code.
* `Makefile.PL` is a modulino: run it, or `require` it and call `arguments`.
* `MANIFEST` lists the distributed files. `scratch/` isn't distributed.

## Perl and prerequisites

* The minimum perl is 5.10 (`MIN_PERL_VERSION` in `Makefile.PL`).
* `Makefile.PL` asks which protocols to support, and that sets the
  prerequisites. The default is both. Set `PERL_MM_USE_DEFAULT=1` to skip
  the question.

## Tests

* Run `perl Makefile.PL`, `make`, then `make test`.
* Don't use `prove -l`. There is XS code, so it fails without a build, or
  quietly uses an installed version's. After `make`, `prove -b t` works.
* There is no `t/test_manifest`; every `t/*.t` file runs.
* `t/03-packet.t` needs Math::GMP and String::CRC32.
* Set `TEST_AUTHOR`, `TEST_CRITIC` or `TEST_SPELL` for the `t/99-*` tests.

## Keep in mind

* Deprecated algorithms (CBC, 3DES, arcfour, hmac-sha1, hmac-md5, ssh-dss,
  group1-sha1) are supported but off by default. Users turn them on with
  options such as `Ciphers +aes256-cbc`.
* The socket is non-blocking.
