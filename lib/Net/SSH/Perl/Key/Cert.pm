package Net::SSH::Perl::Key::Cert;
use strict;
use warnings;

use base qw( Net::SSH::Perl::Key );

sub init {
    my $key = shift;
    my($blob, $datafellows, $sig_algs) = @_;
    $key->{blob} = $blob;

    my $name = unpack 'N/a', $blob;
    # As for an RSA key, use the strongest that the server has
    my %server = map { $_ => 1 } split /,/, $sig_algs || '';
    my($algorithm) = grep { $server{$_} } qw( rsa-sha2-512 rsa-sha2-256 );
    $name =~ s/^ssh-rsa-/$algorithm-/ if $algorithm;
    $key->{ssh_name} = $name;
    }

sub ssh_name { $_[0]->{ssh_name} }

# The server and the agent need the same bytes that the agent gave us
sub as_blob { $_[0]->{blob} }

sub equal { $_[0]->as_blob eq $_[1]->as_blob }

# As in ssh, this is for the key that's in the certificate, so it's the same
# as the fingerprint of the key by itself
sub fingerprint_raw {
    my $key = shift;
    ( my $type = unpack 'N/a', $key->as_blob ) =~ s/-cert-v01\@openssh\.com\z//;
    my $parts = $type eq 'ssh-ed25519' ? 1 : $type eq 'ssh-dss' ? 4 : 2;

    # The parts of the key come after the type and a nonce
    my(undef, undef, @public) = unpack '(N/a)' . ( 2 + $parts ), $key->as_blob;
    pack '(N/a*)*', $type, @public;
    }

1;
__END__

=head1 NAME

Net::SSH::Perl::Key::Cert - A certificate from ssh-agent

=head1 DEPRECATED

B<This module is part of Net::SSH::Perl, which is deprecated.> Use
L<Net::OpenSSH> instead.

=head1 SYNOPSIS

    use Net::SSH::Perl::Key;
    my $certificate = Net::SSH::Perl::Key->new_from_agent_blob($blob);

=head1 DESCRIPTION

I<Net::SSH::Perl::Key::Cert> subclasses I<Net::SSH::Perl::Key> for a
certificate that I<ssh-agent> has. A certificate is a public key that a
certificate authority signed, so that a server which trusts the authority
accepts the key.

This class doesn't check the certificate, since the server does that. It
can't sign or verify anything either. The agent has the private key, so use
the I<sign> method in L<Net::SSH::Perl::Agent>.

=head1 USAGE

I<Net::SSH::Perl::Key::Cert> implements the parts of the interface in
L<Net::SSH::Perl::Key> that public key authentication needs. Any
differences are described here.

=head2 $key->ssh_name

Returns the name of the algorithm to use with the server, such as
C<ssh-ed25519-cert-v01@openssh.com>. For an RSA key, that's the one with the
strongest signature that the server supports, such as
C<rsa-sha2-512-cert-v01@openssh.com>.

=head2 $key->as_blob

Returns the certificate exactly as the agent gave it.

=head1 AUTHOR & COPYRIGHTS

Please see the Net::SSH::Perl manpage for author, copyright,
and license information.

=cut
