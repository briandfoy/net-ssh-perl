#!/usr/bin/perl

use strict;
use warnings;

use File::Spec;
use File::Temp qw( tempdir );
use Test::More;

use Net::SSH::Perl::Key;

my $dir = tempdir( CLEANUP => 1 );

my %make_key = (
    Ed25519  => sub { Net::SSH::Perl::Key->keygen('Ed25519') },
    RSA      => sub { Net::SSH::Perl::Key->keygen('RSA', 1024) },
    ECDSA256 => sub { Net::SSH::Perl::Key->keygen('ECDSA256') },
    DSA      => sub {
        my $key = Net::SSH::Perl::Key->new('DSA');
        $key->{dsa}->generate_key(20, 128);
        $key;
    },
    # keygen needs Crypt::RSA, so use a tiny key made by hand
    RSA1     => sub {
        srand(1);    # no Ctrl-Z in the check bytes, which ends a file on Windows
        my $key = Net::SSH::Perl::Key->new('RSA1');
        my %num = ( n => 3233, e => 17, d => 2753, u => 38, p => 61, q => 53 );
        $key->{rsa}{$_} = Math::GMP->new($num{$_}) for keys %num;
        $key->{rsa}{bits} = 12;
        $key;
    },
);

for my $type (sort keys %make_key) {
    subtest "$type without a file name" => sub {
        plan skip_all => 'RSA1 keys need Math::GMP'
            if $type eq 'RSA1' && !eval { require Math::GMP };

        my $key = $make_key{$type}->();
        my $content = eval { $key->write_private };
        is( $@, '', 'write_private lives' );
        like( $content, qr/PRIVATE KEY/, 'returns the key' );
        ok( same_key( $type, $key, $content ), 'the key reads back' );
    };
}

subtest 'Ed25519 without a file name, encrypted' => sub {
    my $key = $make_key{Ed25519}->();
    my $content = eval { $key->write_private(undef, 'secret') };
    is( $@, '', 'write_private lives' );
    ok( same_key( 'Ed25519', $key, $content, 'secret' ), 'the key reads back' );
};

subtest 'Ed25519 file' => sub {
    my $key  = $make_key{Ed25519}->();
    my $file = File::Spec->catfile( $dir, 'ed25519' );
    {
        local $\ = "\n";
        $key->write_private($file);
    }
    my $content = slurp($file);
    is( scalar( grep { length > 64 } split /\n/, $content ), 0,
        'no line is longer than 64 columns' );
    unlike( $content, qr/\n\n/, '$\ does not add blank lines' );
    ok( same_key( 'Ed25519', $key, $content ), 'the key reads back' );
};

done_testing();

sub same_key {
    my($type, $key, $content, $passphrase) = @_;
    return unless defined $content;
    my $file = File::Spec->catfile( $dir, 'copy' );
    open my $fh, '>', $file or die "Can't write to $file: $!";
    print $fh $content;
    close $fh or die "Can't close $file: $!";
    my $copy = eval {
        Net::SSH::Perl::Key->read_private( $type, $file, $passphrase );
    };
    $copy && $copy->equal($key);
}

sub slurp {
    my($file) = @_;
    open my $fh, '<', $file or die "Can't open $file: $!";
    local $/;
    <$fh>;
}
