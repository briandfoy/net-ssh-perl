#!/usr/bin/perl
use strict;
use warnings;

use Net::SSH::Perl;
use Net::SSH::Perl::Key;

=head1 NAME

certificate.pl - log in with an SSH certificate

=head1 SYNOPSIS

	% perl certificate.pl user@host key_file [command]

	% perl certificate.pl mango@host.example ~/.ssh/id_ed25519 uptime

=head1 DESCRIPTION

This shows what's in the certificate for a key, logs in with it, and runs a
command. The default command is C<uname -a>.

The certificate has to be next to the private key, in a file with the same
name and F<-cert.pub> at the end, which is where I<ssh-keygen> puts it. This
makes one for the user C<mango> that's good for a day:

	% ssh-keygen -s user_ca -I my-cert -n mango -V +1d ~/.ssh/id_ed25519.pub

The server has to trust the key that signed the certificate. See "USING A
CERTIFICATE" in L<Net::SSH::Perl> for all of the steps, and for how to use a
certificate in I<ssh-agent>.

=cut

my( $login, $key_file, @command ) = @ARGV;
my( $user, $host ) = split /@/, $login || '', 2;
die "Usage: $0 user\@host key_file [command]\n"
	unless $host and defined $key_file;
@command = 'uname -a' unless @command;

my $certificate_file = "$key_file-cert.pub";
my $certificate = Net::SSH::Perl::Key->read_certificate( $certificate_file )
	or die "There's no certificate that I can use in $certificate_file\n";

print 'Certificate: ', $certificate->key_id, "\n";
print 'Good for:    ', join( ', ', $certificate->principals ) || 'any user', "\n";
print 'Valid now:   ', $certificate->is_valid ? 'yes' : 'no', "\n";

my $ssh = Net::SSH::Perl->new( $host,
	'identity_files' => [ $key_file ],               # it finds the certificate itself
	'options'        => [ 'IdentitiesOnly yes' ],    # don't use ssh-agent
	# 'debug'        => 1,                           # show each thing that it tries
	);
$ssh->login( $user );

my( $out, $err, $exit ) = $ssh->cmd( join ' ', @command );
print $out if defined $out;
print STDERR $err if defined $err;
exit $exit;
