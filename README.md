# FV - File Validator

Blockchain-based file validation service

Program fv.php connects to the local Emercoin wallet node. Please, edit
following line for setup the actual EMC wallet credentials:

$emcCONNECT = "http://user:secret_pass@localhost:6662";


Script usage:

0. Test connection to Emercoin wallet

./fv.php -getinfo


1. Generate signatures:

./fv.php filename 'validator|score'

Example:
./fv.php emercoin-0.7.10-win64-setup.exe "olegarch|100"

The score can be omitted, it is 100 by default.

Program returns NVS key and signature for uploat to Emercoin NVS:


        FV signature for upload to NVS fv-record:
        NVS Key:
	        fv:sha256=169dc5dd293cd82f84737055403ae87a62008072d785376f56f6d309288a092a
        Signature line:
	        SIG=olegarch|100|H32Bp3cLoqBFvlyUIIXLrKX3TD+IG2aX2dmegy4oIxGEWeKBw9YTITKWaFWM4UdejEgpH5em4Gi/ZfoZFU69Owk=


2. Validate file:

./fv.php filename

Example:
./fv.php emercoin-0.7.11-x86_64-linux-gnu.tar.bz2

Program check al signatures, specific for this file, and will print out:


        File emercoin-0.7.11-x86_64-linux-gnu.tar.bz2; FV-record created: 2022-02-08 20:25 UTC, updated: 2022-02-08 20:25 UTC

        File info from NVS:
	        Emercoin core wallet 0.7.11, Linux-x86_64
	        File: emercoin-0.7.11-x86_64-linux-gnu.tar.bz2
	        Download: https://emercoin.com/en/for-coinholders#download

        Validation results:
	        emercoin/EMERCOIN [Emercoin File Validator] created 2020-08-20 05:26 UTC, updated 2020-08-20 05:26 UTC; Signature PASSED
	        olegarch/OLEGARCH [Oleg Khovayko FV] created 2020-08-20 14:47 UTC, updated 2020-08-20 14:47 UTC; Signature PASSED

A signature fails, if the validator name is expired or deleted. If the
validator has moved its name to a new address, its old signatures are
shown as *REVOKED*.
