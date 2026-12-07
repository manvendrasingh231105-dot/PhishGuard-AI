#!/bin/sh
# Downloads the jsQR decoder into lib/ (needed for the QR-phishing scanner on Windows/Linux Chrome).
mkdir -p lib && curl -L -o lib/jsQR.min.js https://cdnjs.cloudflare.com/ajax/libs/jsQR/1.4.0/jsQR.min.js && echo "saved lib/jsQR.min.js"
