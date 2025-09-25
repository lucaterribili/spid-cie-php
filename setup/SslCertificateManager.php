<?php

namespace SPID_PHP;

use Composer\Script\Event;
use SPID_PHP\Colors;
use Symfony\Component\Filesystem\Filesystem;

class SslCertificateManager {
    /**
     * Crea il file di configurazione OpenSSL per SPID
     */
    public static function createSpidOpenSSLConfig($config, $colors) {
        if (file_exists('spid-php-openssl.cnf')) {
            return; // File già esistente
        }
        $openssl_config = fopen("spid-php-openssl.cnf", "w");
        fwrite($openssl_config, "oid_section = spid_oids\n");
        fwrite($openssl_config, "\n[ req ]\n");
        fwrite($openssl_config, "default_bits = 3072\n");
        fwrite($openssl_config, "default_md = sha256\n");
        fwrite($openssl_config, "distinguished_name = dn\n");
        fwrite($openssl_config, "encrypt_key = no\n");
        fwrite($openssl_config, "prompt = no\n");
        fwrite($openssl_config, "req_extensions  = req_ext\n");
        fwrite($openssl_config, "\n[ spid_oids ]\n");
        fwrite($openssl_config, "agidcert=1.3.76.16.6\n");
        if($config['spIsPublicAdministration']) {
            fwrite($openssl_config, "spid-publicsector-SP=1.3.76.16.4.2.1\n");
        } else {
            fwrite($openssl_config, "spid-privatesector-SP=1.3.76.16.4.3.1\n");
        }
        fwrite($openssl_config, "uri=2.5.4.83\n");
        fwrite($openssl_config, "\n[ dn ]\n");
        fwrite($openssl_config, "organizationName=" . $config['spOrganizationName'] . "\n");
        fwrite($openssl_config, "commonName=" . $config['spOrganizationDisplayName'] . "\n");
        fwrite($openssl_config, "uri=" . $config['entityID'] . "\n");
        fwrite($openssl_config, "organizationIdentifier=" . $config['spOrganizationIdentifier'] . "\n");
        fwrite($openssl_config, "countryName=" . $config['spCountryName'] . "\n");
        fwrite($openssl_config, "localityName=" . $config['spLocalityName'] . "\n");
        fwrite($openssl_config, "\n[ req_ext ]\n");
        fwrite($openssl_config, "basicConstraints=CA:FALSE\n");
        fwrite($openssl_config, "keyUsage=critical,digitalSignature,nonRepudiation\n");
        fwrite($openssl_config, "certificatePolicies=@agid_policies,@spid_policies\n");
        fwrite($openssl_config, "\n[ agid_policies ]\n");
        fwrite($openssl_config, "policyIdentifier=agidcert\n");
        fwrite($openssl_config, "userNotice=@agidcert_notice\n");
        fwrite($openssl_config, "\n[ agidcert_notice ]\n");
        fwrite($openssl_config, "explicitText=\"agIDcert\"\n");
        fwrite($openssl_config, "\n[ spid_policies ]\n");
        switch ($config['spIsPublicAdministration']) {
            case true:
                fwrite($openssl_config, "policyIdentifier = spid-publicsector-SP\n");
                break;
            case false:
                fwrite($openssl_config, "policyIdentifier = spid-privatesector-SP\n");
                break;
            default:
                echo $colors->getColoredString("Your Organization type is not correctly set. Please retry installation. Found: " . $config['spIsPublicAdministration'] . "\n", "red");
                fwrite($openssl_config, "ERROR- Interrupted\n");
                fclose($openssl_config);
                die();
                break;
        }
        fwrite($openssl_config, "userNotice=@spid_notice\n");
        fwrite($openssl_config, "\n[ spid_notice ]\n");
        if($config['spIsPublicAdministration']) {
            fwrite($openssl_config, "explicitText=\"cert_SP_Pub\"\n");
        } else {
            fwrite($openssl_config, "explicitText=\"cert_SP_Priv\"\n");
        }
        fclose($openssl_config);
    }

    /**
     * Crea il file di configurazione OpenSSL per CIE
     */
    public static function createCieOpenSSLConfig($config, $colors) {
        if (file_exists('cie-php-openssl.cnf')) {
            return;
        }
        $openssl_config = fopen("cie-php-openssl.cnf", "w");
        fwrite($openssl_config, "oid_section = cie_oids\n");
        fwrite($openssl_config, "\n[ req ]\n");
        fwrite($openssl_config, "default_bits = 3072\n");
        fwrite($openssl_config, "default_md = sha256\n");
        fwrite($openssl_config, "distinguished_name = dn\n");
        fwrite($openssl_config, "encrypt_key = no\n");
        fwrite($openssl_config, "prompt = no\n");
        fwrite($openssl_config, "req_extensions  = req_ext\n");
        fwrite($openssl_config, "\n[ cie_oids ]\n");
        fwrite($openssl_config, "uri=2.5.4.83\n");
        fwrite($openssl_config, "\n[ dn ]\n");
        fwrite($openssl_config, "organizationName=" . $config['spOrganizationName'] . "\n");
        fwrite($openssl_config, "commonName=" . $config['spOrganizationDisplayName'] . "\n");
        fwrite($openssl_config, "uri=" . $config['entityID'] . "\n");
        fwrite($openssl_config, "organizationIdentifier=" . $config['spOrganizationIdentifier'] . "\n");
        fwrite($openssl_config, "countryName=" . $config['spCountryName'] . "\n");
        fwrite($openssl_config, "localityName=" . $config['spLocalityName'] . "\n");
        fwrite($openssl_config, "\n[ req_ext ]\n");
        fclose($openssl_config);
    }

    /**
     * Genera i certificati SPID e CIE
     */
    public static function makeCertificate($event) {
        $colors = new Colors();
        $days = 730;
        $params = $event->getArguments();
        if(count($params)>0 && is_numeric($params[0])) {
            $days = $params[0];
        }
        // SPID
        if(file_exists("spid-php-openssl.cnf")) {
            $cmd = "openssl req -new -x509 -config spid-php-openssl.cnf -days " . $days .
                    " -keyout ./spid-sp.pem" .
                    " -out ./spid-sp.crt" .
                    " -extensions req_ext ";
            echo $colors->getColoredString("\nMaking new SPID certificates... \n\n", "white");
            echo $colors->getColoredString($cmd, "white");
            shell_exec($cmd);
            echo $colors->getColoredString("\n\nSPID private key and certificate generated:\n", "white");
            echo $colors->getColoredString("\nspid-sp.pem", "green");
            echo $colors->getColoredString("\nspid-sp.crt", "green");
        }
        // CIE
        if(file_exists("cie-php-openssl.cnf")) {
            $cmd_cie = "openssl req -new -x509 -config cie-php-openssl.cnf -days " . $days .
                    " -keyout ./cie-sp.pem" .
                    " -out ./cie-sp.crt" .
                    " -extensions req_ext ";
            echo $colors->getColoredString("\nMaking new CIE certificates... \n\n", "white");
            echo $colors->getColoredString($cmd_cie, "white");
            shell_exec($cmd_cie);
            echo $colors->getColoredString("\n\nCIE private key and certificate generated:\n", "white");
            echo $colors->getColoredString("\ncie-sp.pem", "green");
            echo $colors->getColoredString("\ncie-sp.crt", "green");
        }
        if(!file_exists("spid-php-openssl.cnf") && !file_exists("cie-php-openssl.cnf")) {
            echo "\nNo OpenSSL configuration files found (spid-php-openssl.cnf or cie-php-openssl.cnf)\n\n";
            exit(1);
        }
        echo $colors->getColoredString("\n\nPlease copy the generated certificates into the following paths:\n cert/\n vendor/simplesamlphp/simplesamlphp/cert/\n\n", "yellow");
    }
}

