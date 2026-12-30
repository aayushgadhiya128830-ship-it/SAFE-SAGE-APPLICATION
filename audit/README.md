# Reproducing the audit evidence
- corpora/*.tsv      labelled test sets (synthetic, author-written). `dev` and `adversarial` were used for tuning; `holdout` was blind
                     only on its first run; `blind2` was never used for tuning. Same files are in SS User/app/src/test/resources/detection.
- Eval.java          prints TP/FP/TN/FN, precision, recall, F1:  javac -cp <compiled risk package> Eval.java && java -Dcorpus=corpora/blind2.tsv -cp .:<risk classes> Eval 30
- tls/               make_certs.sh + LinkIntelTest.java (35 controlled tests of DNS/TLS/RDAP/short-link logic)
- worker/            worker_unit_test.mjs (16 mocked tests of failover, retries, billing errors, sanitising). Run: node worker_unit_test.mjs (copy worker.js next to it)
No API keys are stored in this folder.
