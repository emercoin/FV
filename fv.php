#!/usr/bin/php
<?php
// Emercoin File Validator (FV)
// License: BSD 
// Author: Oleg Khovayko (olegarch)
// Created: Aug, 23, 2020

// URL for connect to Emercoin wallet 
$emcCONNECT = "http://user:secret_pass@localhost:6662";

// Hash algorithm for using
$algo = "sha256";

//------------------------------------------------------------------------------
// Performs NVS-request to EMC wallet
// Returns JSON of response result. Exit with err print, if error
// Example:
// $ret = EMC_req('name_show', array('val:emercoin'), "Unable to run name_show");
function EMC_req($cmd, $params, $errtxt) {
  $ret = EMC_try($cmd, $params, $err);
  if(is_null($err))
    return $ret;
  // Eror handler
  printf("ERROR: %s\n%s\nFail request details: cmd=[%s] and params:\n", $err, $errtxt, $cmd);
  print_r($params);
  exit(1);
} // EMC_req

//------------------------------------------------------------------------------
// Same as EMC_req, but doesn't exit: returns NULL and sets $err on error
function EMC_try($cmd, $params, &$err) {
  global $emcCONNECT;
  $err = NULL;
  // Prepares the request
  $request = json_encode(array(
    'method' => $cmd,
    'params' => $params,
    'id' => '1'
  ));
  // Prepare and performs the HTTP POST
  $opts = array ('http' => array (
    'method'  => 'POST',
    'header'  => 'Content-type: application/json',
    'content' => $request
  ));
  // The wallet answers 500 on RPC errors: read the body anyway, it has the error message
  $opts['http']['ignore_errors'] = true;
  $fp = @fopen($emcCONNECT, 'rb', false, stream_context_create($opts));
  if(!$fp) {
    $err = "Unable connect wallet";
    return NULL;
  }
  $rc = json_decode(stream_get_contents($fp), true);
  fclose($fp);
  if(!is_array($rc)) {
    $err = "Bad answer from wallet, check user and password";
    return NULL;
  }
  if(!is_null($rc['error'] ?? NULL)) {
    $err = $rc['error']['message'] ?? print_r($rc['error'], true);
    return NULL;
  }
  return $rc['result'];
} // EMC_try

//------------------------------------------------------------------------------
// Sanity check for assurance - all charas from $str within charest $set
// Exit, if error
function Sanity($str, $set): void {
    $len = strlen($str);
    $bad = strspn($str, $set);
    if($len != $bad) {
        printf("String [%s] contains unallowed symbol=%c, not specified within [%s], in the position %d\n", 
                $str, ord($str[$bad]), $set, $bad);
        exit(1);
    }
} // Sanity

//------------------------------------------------------------------------------
// Returns true, if all chars from $str are within charset $set
function InSet($str, $set) {
  return strlen($str) > 0 && strspn($str, $set) == strlen($str);
} // InSet

//------------------------------------------------------------------------------
// Date in UTC, the same as in the wallet
function DateUTC($time) {
  return gmdate('Y-m-d H:i', $time) . " UTC";
} // DateUTC

//------------------------------------------------------------------------------
// Validate single signature line
// Params:
//   $line       : signature line
//   $search_key : NVS search key
//  Return 0 if OK, or 1 if error
// Example:
// $rc = validate_signature(
//         'fv:sha256=169dc5dd293cd82f84737055403ae87a62008072d785376f56f6d309288a092a', 
//         'SIG=emercoin|100|IH0yysgQpP1xIjRcJPrWaDVrl9B35BfrNcgOdwNm1gjFeE2zpKZZooSd55LydWlPnnlfnLiI+2Q1VUzzsD/8irE=');
function validate_signature($line, $search_key) {
  // echo("\t$line\n");
  $parts = explode('|', $line);
  if(count($parts) != 3) {
      echo("\tInvalid signature line[". $line ."], validation *FAIL*\n");
      return 1;
  }
  list($validator, $score, $sig) = $parts;
  $validator = preg_replace('/^SIG=/', '', $validator);
  // A malformed line fails, but doesn't stop checking other lines
  if(!InSet($validator, "abcdefghijklmnopqrstuvwxyz-.") || !InSet($score, "0123456789-.")) {
      echo("\tInvalid validator or score in line[". $line ."], validation *FAIL*\n");
      return 1;
  }
  $valnvs = EMC_try('name_show', array("val:" . $validator), $err);
  if(is_null($valnvs)) {
      printf("\t%s/%s not found in NVS; Signature *FAIL*\n", $validator, strtoupper($validator));
      return 1;
  }
  $freetext = preg_replace('/[^[:print:]]/', '', $valnvs['value']);
  // An expired or deleted validator has no valid signatures, even if its address is the same
  if(isset($valnvs['deleted']) || isset($valnvs['expired'])) {
      printf("\t%s/%s [%s] is %s; Signature *FAIL*\n", $validator, strtoupper($validator), $freetext,
             isset($valnvs['deleted'])? "deleted" : "expired");
      return 1;
  }
  // name_history starts from the current life of the name: the first record is its creation
  $history = EMC_req('name_history', array("val:" . $validator), "Unable to run name_history");
  $created = $history[0]['time'];
  $sigaddr = $valnvs['address'];
  $verstr = join('|', array($validator, $score, $search_key));
  // echo("verstr=$verstr;\n");
  // A malformed signature is an RPC error: count it as a failed one
  $valresult = EMC_try('verifymessage', array($sigaddr, $sig, $verstr), $err) === true;
  $status = $valresult? "PASSED" : "*FAIL*";
  if(!$valresult && is_null($err)) {
    // Moving the name to a new address revokes all signatures of the validator
    $full = EMC_req('name_history', array("val:" . $validator, true), "Unable to run name_history");
    foreach($full as $op)
      if($op['address'] != $sigaddr && EMC_try('verifymessage', array($op['address'], $sig, $verstr), $err) === true) {
        $status = "*REVOKED*";
        break;
      }
  }

  printf("\t%s/%s [%s] created %s, updated %s; Signature %s\n", $validator, strtoupper($validator), $freetext,
         DateUTC($created), DateUTC($valnvs['time']), $status);
  return $valresult? 0 : 1;
} // validate_signature

//------------------------------------------------------------------------------
// MAIN
// Help print, if no params
if($argc == 1) {
  printf("Emercoin File Validator\n");
  printf("Usage:\n\t%s fname [validatorID|score]\n", $argv[0]);
  printf("\tIf specified fname only, validate fname with Emercoin FV service.\n");
  printf("\tIf specified fname and validatorID, generates validation signature.\n");
  printf("Example:\n\t%s emercoin-0.7.10-win64-setup.exe 'emercoin|100'\n\n", $argv[0]);
  exit(0);
}

// Just test wallet connection with getinfo
if($argv[1] === '-getinfo') {
  echo("getinfo test started\n");
  $getinfo = EMC_req('getinfo', array(), "Unable connect wallet");
  print_r($getinfo);
  exit(0);
}

// Build search key from filename argv[1]
$fname = $argv[1];
if(!file_exists($fname)) {
  printf("%s: Missing input file: %s\n", $argv[0], $argv[1]);
  exit(1);
}

$search_key = "fv:" . $algo . "=" . hash_file($algo, $fname);
// $search_key = "fv:sha256=169dc5dd293cd82f84737055403ae87a62008072d785376f56f6d309288a092a";
// printf("Skey=%s\n", $search_key);

// Presents 2nd param 'validator|score' - program runs in signature generation mode
if($argc > 2) {
    // Generate signature with specific validator name and score
    $parts = explode('|', $argv[2]);
    $validator = $parts[0];
    $score = $parts[1] ?? "100";
    Sanity($validator, "abcdefghijklmnopqrstuvwxyz-.");
    Sanity($score, "0123456789-.");
    $valnvs = EMC_req('name_show', array("val:" . $validator), "Validator missing in NVS name: " . $validator);
    if(isset($valnvs['deleted']) || isset($valnvs['expired'])) {
      printf("Validator name val:%s is expired or deleted, its signatures are not valid\n", $validator);
      exit(1);
    }
    $sigaddr = $valnvs['address'];
    $sigmsg = join('|', array($validator, $score, $search_key));
    // printf("sigmsg=[%s]\n", $sigmsg);
    $signature = EMC_req('signmessage', array($sigaddr, $sigmsg), "Unable to signmessage");
    echo("FV signature for upload to NVS FV-record:\n");
    echo("NVS Key:\n\t$search_key\n");
    echo("Signature line:\n\tSIG=" . join('|', array($validator, $score, $signature)) . "\n\n");
    exit(0);
} // Generate signature

// No 2nd param - program validetes signature(s) for specified file
$valnvs = EMC_req('name_show', array($search_key), "Missing NVS FV-record for your file " . $fname . " or Emer node access denied");
// print_r($valnvs);

if(isset($valnvs['deleted']) || isset($valnvs['expired'])) {
  printf("File %s; FV-record is %s, and no longer valid\n", $fname, isset($valnvs['deleted'])? "deleted" : "expired");
  exit(2);
}
$history = EMC_req('name_history', array($search_key), "Unable to run name_history");
printf("File %s; FV-record created: %s, updated: %s\n\nFile info from NVS:\n", $fname,
       DateUTC($history[0]['time']), DateUTC($valnvs['time']));
// The record can be written with Windows line ends
$lines = explode("\n", str_replace("\r", "", $valnvs['value']));

$rc = 2; // Error, if no any signature!

// Print free form file info, ignore '^SIG=\w*' signature lines
foreach($lines as $line)
  if(strpos($line, "SIG=") !== 0)
    echo("\t" . preg_replace('/[^[:print:]]/', '', $line) . "\n");
  else
    $rc = 0;

// Validate signatures and print out
echo("\nValidation results:\n");
foreach($lines as $line) 
  if(strpos($line, "SIG=") === 0)
    $rc |= validate_signature($line, $search_key);

exit($rc);
?>
