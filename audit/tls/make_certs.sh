#!/bin/bash
# Creates the controlled certificates used by LinkIntelTest (CA-signed valid / expired / mismatch, self-signed, directly-trusted expired).
set -e; K="keytool -storepass changeit -keypass changeit"
$K -genkeypair -alias selfsig -keyalg RSA -keysize 2048 -dname "CN=localhost" -ext SAN=dns:localhost -validity 30 -keystore selfsig.jks
$K -genkeypair -alias direct -keyalg RSA -keysize 2048 -dname "CN=localhost" -ext SAN=dns:localhost -startdate "2020/01/01 00:00:00" -validity 30 -keystore directexp.jks
keytool -exportcert -alias direct -keystore directexp.jks -storepass changeit -file direct.crt
$K -genkeypair -alias ca -keyalg RSA -keysize 2048 -dname "CN=SafeSage Test CA" -ext bc:c -validity 3650 -keystore ca.jks
keytool -exportcert -alias ca -keystore ca.jks -storepass changeit -rfc -file ca.crt
mkleaf() { name=$1; $K -genkeypair -alias $name -keyalg RSA -keysize 2048 -dname "$2" -keystore leaf_$name.jks
  keytool -certreq -alias $name -keystore leaf_$name.jks -storepass changeit -file $name.csr
  SD=""; [ -n "$4" ] && SD="-startdate \"$4\""
  eval keytool -gencert -alias ca -keystore ca.jks -storepass changeit -infile $name.csr -outfile $name.crt -rfc -ext SAN=$3 -validity 30 $SD
  keytool -importcert -noprompt -alias ca -file ca.crt -keystore leaf_$name.jks -storepass changeit
  keytool -importcert -noprompt -alias $name -file $name.crt -keystore leaf_$name.jks -storepass changeit; }
mkleaf good "CN=localhost" dns:localhost ""
mkleaf expired "CN=localhost" dns:localhost "2020/01/01 00:00:00"
mkleaf mismatch "CN=wrong.example" dns:wrong.example ""
keytool -importcert -noprompt -alias ca -file ca.crt -keystore trust.jks -storepass changeit
keytool -importcert -noprompt -alias direct -file direct.crt -keystore trust.jks -storepass changeit
echo "run: javac -d out <risk sources> LinkIntelTest.java && java -Djavax.net.ssl.trustStore=trust.jks -Djavax.net.ssl.trustStorePassword=changeit -cp out com.safesage.user.risk.LinkIntelTest"
