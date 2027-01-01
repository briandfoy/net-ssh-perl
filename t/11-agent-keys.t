#!/usr/bin/perl

use strict;
use warnings;

use File::Spec;
use Test::More;

use Net::SSH::Perl;
use Net::SSH::Perl::Agent;
use Net::SSH::Perl::Auth::PublicKey;
use Net::SSH::Perl::AuthMgr;
use Net::SSH::Perl::Buffer;
use Net::SSH::Perl::Constants qw( SSH2_MSG_USERAUTH_PK_OK );
use Net::SSH::Perl::Key;
use Net::SSH::Perl::Packet;

=head1 NAME

11-agent-keys.t - check logging in with a key from ssh-agent

=head1 DESCRIPTION

An RSA key can sign with SHA-1, SHA-256 or SHA-512. The client has to
tell B<ssh-agent> which one to use, with the flags in the request. This
module always sent 0, which means SHA-1, and newer versions of OpenSSH
refuse that.

Logging in with a key from the agent takes these steps:

=over 4

=item 1. The client gets the public keys from the agent.

=item 2. It asks the server if it would accept a key, and names the
signature algorithm.

=item 3. The server says yes.

=item 4. The client asks the agent for the signature, and sends it.

=back

This test plays the parts of the agent and the server, so it doesn't
need either one. It replaces the method that talks to the agent's socket
and the one that sends a packet to the server. Each subtest uses a
different list of algorithms from the server, and checks that:

=over 4

=item * Both packets name the strongest algorithm in the list.

=item * The public key in them still has the type C<ssh-rsa>, whatever
the signature algorithm is (RFC 8332, section 3).

=item * The signature is the type that the packet says it is, and it's
valid.

=back

The agent here only knows a key by its exact bytes, so it also refuses to
sign if the client changes the type of the key.

The agent can have a certificate for a key too. The client uses it in the
same way, but the algorithm's name ends in C<-cert-v01@openssh.com>. The
signature is still the one that the key makes, without that ending. If it's
a type of certificate that this module doesn't support, the client skips it
and uses the next key.

=cut

my($agent_key, @agent_blobs, @sent);
{
    no warnings 'redefine';
    *Net::SSH::Perl::Agent::request = \&agent_reply;
    *Net::SSH::Perl::Packet::send   = sub { push @sent, $_[0]->{data}->bytes; 1 };
    }

my $rsa     = Net::SSH::Perl::Key->keygen( 'RSA', 1024 );
my $ed25519 = Net::SSH::Perl::Key->keygen('Ed25519');

my @tests = (
    # key       server's list                                  expected
    [ $rsa,     'ssh-ed25519,ssh-rsa,rsa-sha2-256,rsa-sha2-512', 'rsa-sha2-512' ],
    [ $rsa,     'ssh-ed25519,rsa-sha2-256',                      'rsa-sha2-256' ],
    [ $rsa,     'ssh-ed25519,ssh-rsa',                           'ssh-rsa'      ],
    [ $rsa,     undef,                                           'ssh-rsa'      ],
    [ $ed25519, 'ssh-ed25519,ssh-rsa,rsa-sha2-256,rsa-sha2-512', 'ssh-ed25519'  ],
    );

for my $test (@tests) {
    my($key, $list, $expected) = @$test;
    my $name = join ' ', $key->ssh_name, 'key,', defined $list ? "server has $list" : 'server sends no list';
    subtest $name => sub {
        my($query, $request) = log_in( $key, $list );

        is $query->{algorithm}, $expected, 'asks about the right algorithm';
        is $query->{blob}, $key->as_blob, 'sends the same public key as the agent';

        ok $request, 'sends a signature' or return;
        is $request->{algorithm}, $expected, 'signs with the right algorithm';
        is $request->{blob}, $key->as_blob, 'sends the same public key again';
        is $request->{signature_type}, $expected, 'the signature has that type';
        ok $key->verify( @$request{qw( signature signed )} ), 'the signature is valid';
        };
    }

my $ca  = Net::SSH::Perl::Key->keygen('Ed25519');
my $all = 'ssh-ed25519,ssh-rsa,rsa-sha2-256,rsa-sha2-512';
my($p256, $p384, $p521) = map { Net::SSH::Perl::Key->keygen("ECDSA$_") } 256, 384, 521;

my @certificates = (
    # key       certificate's type                         server's list               algorithm                                  signature
    [ $rsa,     'ssh-rsa-cert-v01@openssh.com',             $all,                       'rsa-sha2-512-cert-v01@openssh.com',        'rsa-sha2-512'        ],
    [ $rsa,     'ssh-rsa-cert-v01@openssh.com',             'ssh-ed25519,rsa-sha2-256', 'rsa-sha2-256-cert-v01@openssh.com',        'rsa-sha2-256'        ],
    [ $rsa,     'ssh-rsa-cert-v01@openssh.com',             undef,                      'ssh-rsa-cert-v01@openssh.com',             'ssh-rsa'             ],
    [ $ed25519, 'ssh-ed25519-cert-v01@openssh.com',         $all,                       'ssh-ed25519-cert-v01@openssh.com',         'ssh-ed25519'         ],
    [ $p256,    'ecdsa-sha2-nistp256-cert-v01@openssh.com', $all,                       'ecdsa-sha2-nistp256-cert-v01@openssh.com', 'ecdsa-sha2-nistp256' ],
    [ $p384,    'ecdsa-sha2-nistp384-cert-v01@openssh.com', $all,                       'ecdsa-sha2-nistp384-cert-v01@openssh.com', 'ecdsa-sha2-nistp384' ],
    [ $p521,    'ecdsa-sha2-nistp521-cert-v01@openssh.com', $all,                       'ecdsa-sha2-nistp521-cert-v01@openssh.com', 'ecdsa-sha2-nistp521' ],
    );

for my $test (@certificates) {
    my($key, $type, $list, $algorithm, $signature) = @$test;
    my $name = join ' ', "$type,", defined $list ? "server has $list" : 'server sends no list';
    subtest $name => sub {
        my $certificate = certificate( $key, $type );
        my($query, $request) = log_in( $key, $list, $certificate );

        ok $query, 'asks about the certificate' or return;
        is $query->{algorithm}, $algorithm, 'asks about the right algorithm';
        is $query->{blob}, $certificate, 'sends the same certificate as the agent';

        ok $request, 'sends a signature' or return;
        is $request->{algorithm}, $algorithm, 'signs with the right algorithm';
        is $request->{blob}, $certificate, 'sends the same certificate again';
        is $request->{signature_type}, $signature, 'the signature has the type of the key';
        ok $key->verify( @$request{qw( signature signed )} ), 'the signature is valid';

        is( Net::SSH::Perl::Key->new_from_agent_blob($certificate)->fingerprint,
            $key->fingerprint, 'the fingerprint is the same as for the key' );
        };
    }

subtest 'a certificate for a type we do not support' => sub {
    my $certificate = certificate( $ed25519, 'sk-ssh-ed25519-cert-v01@openssh.com' );
    my($query) = log_in( $ed25519, $all, $certificate, $ed25519->as_blob );
    is $query->{algorithm}, 'ssh-ed25519', 'asks about the next key';
    };

done_testing;

# Log in with the key in the agent, and return both of the packets. The
# agent has the key, unless there's a list of what it has instead.
sub log_in {
    ( $agent_key, my $list, @agent_blobs ) = @_;
    @agent_blobs = $agent_key->as_blob unless @agent_blobs;
    @sent = ();

    my $ssh = Net::SSH::Perl->new( 'dummy',
        _test       => 1,
        protocol    => 2,
        user_config => File::Spec->devnull,
        identity_files => [] );    # not the real ones in the home directory
    $ssh->set_protocol(2);
    $ssh->session_id('session');
    $ssh->config->set( 'user', 'someone' );
    $ssh->{'server-sig-algs'} = $list;
    $ssh->{datafellows} = 0;

    my $agent = bless { version => 2 }, 'Net::SSH::Perl::Agent';
    my $mgr   = bless { ssh => $ssh, agent => $agent }, 'Net::SSH::Perl::AuthMgr';
    my $auth  = Net::SSH::Perl::Auth::PublicKey->new($ssh);
    $auth->mgr($mgr);
    $auth->authenticate;
    return unless @sent;
    my $query = parse( $sent[0] );

    # the server accepts the key, and repeats what the client sent
    my $reply = Net::SSH::Perl::Packet->new( $ssh,
        type => SSH2_MSG_USERAUTH_PK_OK,
        data => buffer() );
    $reply->put_str( $query->{$_} ) for qw( algorithm blob );
    $mgr->handler_for(SSH2_MSG_USERAUTH_PK_OK)->( $mgr, $reply );

    return $query, $sent[1] && parse( $sent[1] );
    }

# Take apart a publickey request
sub parse {
    my $packet = buffer(shift);
    $packet->get_int8;                 # message type
    $packet->get_str for 1 .. 3;       # user, service, method
    my $has_signature = $packet->get_int8;

    my %request;
    $request{$_} = $packet->get_str for qw( algorithm blob );
    return \%request unless $has_signature;

    # it signs the session ID and everything before the signature
    my $signed = buffer();
    $signed->put_str('session');
    $signed->append( $packet->bytes( 0, $packet->offset ) );
    $request{signed}         = $signed->bytes;
    $request{signature}      = $packet->get_str;
    $request{signature_type} = buffer( $request{signature} )->get_str;
    \%request;
    }

# A certificate that the CA signed, from OpenSSH's PROTOCOL.certkeys
sub certificate {
    my($key, $type) = @_;
    my(undef, @public) = unpack '(N/a)*', $key->as_blob;
    my $certificate = pack '(N/a*)*', $type, 'nonce', @public;
    $certificate .= pack 'N2 N N/a* N/a* N2 N2 (N/a*)4',
        0, 1,                          # serial number
        1,                             # it's for a user
        'key ID',
        pack( 'N/a*', 'someone' ),     # the usernames it's good for
        0, 0,                          # valid from the start of time
        0xFFFF_FFFF, 0xFFFF_FFFF,      # to the end of it
        '',                            # critical options
        '',                            # extensions
        '',                            # reserved
        $ca->as_blob;
    my $signature = buffer();
    $signature->append($certificate);
    $signature->put_str( $ca->sign($certificate) );
    $signature->bytes;
    }

# The agent's side, from draft-miller-ssh-agent
sub agent_reply {
    my $request = $_[1];
    my $reply   = buffer();
    my $type    = $request->get_int8;

    if( $type == 11 ) {                # SSH_AGENTC_REQUEST_IDENTITIES
        $reply->put_int8(12);          # SSH_AGENT_IDENTITIES_ANSWER
        $reply->put_int32( scalar @agent_blobs );
        for my $blob (@agent_blobs) {
            $reply->put_str($blob);
            $reply->put_str('comment');
            }
        return $reply;
        }

    my($blob, $data) = map { $request->get_str } 1 .. 2;
    my $flags = $request->get_int32;
    if( $type != 13 or $blob ne $agent_blobs[-1] ) {
        $reply->put_int8(5);           # SSH_AGENT_FAILURE
        return $reply;
        }

    $reply->put_int8(14);              # SSH_AGENT_SIGN_RESPONSE
    $reply->put_str( agent_signature( $data, $flags ) );
    $reply;
    }

sub agent_signature {
    my($data, $flags) = @_;
    my %algorithms = (
        2 => [ 'rsa-sha2-256', 'SHA256' ],    # SSH_AGENT_RSA_SHA2_256
        4 => [ 'rsa-sha2-512', 'SHA512' ],    # SSH_AGENT_RSA_SHA2_512
        );
    return $agent_key->sign($data) unless $flags;

    my($name, $digest) = @{ $algorithms{$flags} };
    my $signature = buffer();
    $signature->put_str($name);
    $signature->put_str( $agent_key->{rsa_priv}->sign_message( $data, $digest, 'v1.5' ) );
    $signature->bytes;
    }

sub buffer {
    my $buffer = Net::SSH::Perl::Buffer->new( MP => 'SSH2' );
    $buffer->append(shift) if @_;
    $buffer;
    }
