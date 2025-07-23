# Short Title

BID_TTL Bypass in Recharge Auction Allows Premature Settlement, Enabling Cheap CRT Token Minting

## Summary

The `BID_TTL` (Bid Time-To-Live) in the Recharge Auction can be bypassed by manipulating the `current_timestamp` parameter within its permissible range, allowing an auction to be settled `recharge_settle.clsp` prematurely, potentially in the same block with the `recharge_start_auction.clsp` and `recharge_bid.clsp` operations. This undermines the price discovery mechanism and fairness of the auction.

The attacker can exploit this bug to win the auction to mint CRT tokens by paying BYC tokens at the minimum price, thus causing significant loss for the protocol and participants who intended to acquire CRT tokens at fair market prices. 

## Finding Description

The `recharge_settle.clsp` program, which is an operation within the main `recharge_auction.clsp` puzzle, determines if an auction can be settled by checking if the `BID_TTL` has expired since the last bid. The condition used is:

https://cantina.xyz/code/7d650b99-8a40-49d1-9b65-2b060accfbb7/circuit_puzzles/programs/recharge_settle.clsp?lines=47,47

```clsp
(> (- current_timestamp timestamp) bid_ttl)
```

- `current_timestamp` is provided in the solution by the user
- `timestamp` is derived from a `current_timestamp` in a previous successful bid transaction

The `current_timestamp` parameter is constrained by two conditions in both `recharge_settle.clsp` and `recharge_bid.clsp`:

https://cantina.xyz/code/7d650b99-8a40-49d1-9b65-2b060accfbb7/circuit_puzzles/programs/recharge_settle.clsp?lines=69,72

https://cantina.xyz/code/7d650b99-8a40-49d1-9b65-2b060accfbb7/circuit_puzzles/programs/recharge_bid.clsp?lines=69,72

```clsp
      ; current_time minus one tx block time should already be in the past
      (list ASSERT_SECONDS_ABSOLUTE (- current_timestamp MAX_TX_BLOCK_TIME))
      ; make sure that current_timestamp hasn't happen yet, allow it to be in mempool for 5 tx blocks
      (list ASSERT_BEFORE_SECONDS_ABSOLUTE (+ current_timestamp (* 5 MAX_TX_BLOCK_TIME)))

```

### First condition:

T_prev_block = timestamp of previous block

```clsp
(ASSERT_SECONDS_ABSOLUTE (- current_timestamp MAX_TX_BLOCK_TIME))
```

ASSERT_SECONDS_ABSOLUTE Asserts that the previous transaction block was created at at least a given timestamp, in seconds. Ref: https://chialisp.com/conditions/?_highlight=assert_seconds_absolute#assert-seconds-absolute


This means:
```
T_prev_block >= current_timestamp - MAX_TX_BLOCK_TIME
current_timestamp <= T_prev_block + MAX_TX_BLOCK_TIME
current_timestamp <= T_prev_block + 120
```

Because MAX_TX_BLOCK_TIME = 120

### Second condition:

```clsp
ASSERT_BEFORE_SECONDS_ABSOLUTE (+ current_timestamp (* 5 MAX_TX_BLOCK_TIME))
```

ASSERT_BEFORE_SECONDS_ABSOLUTE Asserts that the previous transaction block was created before a given timestamp, in seconds. Ref: https://chialisp.com/conditions/?_highlight=assert_seconds_absolute#assert-before-seconds-absolute


This means:
```
T_prev_block <= current_timestamp + 5 * MAX_TX_BLOCK_TIME
current_timestamp >= T_prev_block - 5 * MAX_TX_BLOCK_TIME
current_timestamp >= T_prev_block - 600
```

So the `current_timestamp` can be in range from `T_prev_block - 600` to `T_prev_block + 120`

This range of 720 seconds is significantly larger than the BID_TTL.

From the Circuit DAO configuration, the default value in `circuit_dao/circuit/managedao.py`.

https://cantina.xyz/code/5ab72155-5482-4e94-9a5a-883d95acc729/managedao.py?lines=66,66

```
RECHARGE_AUCTION_BID_TTL = 300
```

A malicious actor can exploit this wide range through the following attack scenario:

**Step 1:** Monitor for recharge auction conditions, when the amount in Treasury is below `Treasury Minimum` to start a Recharge Auction by calling `recharge_start_auction.clsp` operation of `recharge_auction.clsp`. This action is permissionless and intended to be run by keepers (Ref: https://docs.circuitdao.com/technical-manual/recharge-auction#operations)

After this step:
- A `recharge_auction` coin is started with amount = 0

**Step 2:** In the same block and spend bundle, the attacker calls `recharge_bid.clsp` operation with:
- `current_timestamp` = `T_prev_block - 5 * MAX_TX_BLOCK_TIME + 1` = `T_prev_block - 599`
- Bid with very small amount `bid_byc_amount` of BYC token, for example `101` mBYC, just bigger the `min_byc_bid_amount`  that is 100 as default configuration. 

https://cantina.xyz/code/7d650b99-8a40-49d1-9b65-2b060accfbb7/circuit_puzzles/programs/recharge_bid.clsp?lines=43,43

```
(> byc_bid_amount min_byc_bid_amount)
```

https://cantina.xyz/code/5ab72155-5482-4e94-9a5a-883d95acc729/managedao.py?lines=67,67

```
100,  # recharge auction minimum bid amount
```

- bid with amount `crt_bid_amount` satisfies the minimum crt price. With `bid_byc_amount`, can mint maximum `crt_bid_amount` = `100_999 mCRT` = `100.999 CRT`


https://cantina.xyz/code/7d650b99-8a40-49d1-9b65-2b060accfbb7/circuit_puzzles/programs/recharge_bid.clsp?lines=33,33

```
crt_price (/ (* byc_bid_amount PRECISION) crt_bid_amount) ; PRECISION = 10^10 
```

https://cantina.xyz/code/7d650b99-8a40-49d1-9b65-2b060accfbb7/circuit_puzzles/programs/recharge_bid.clsp?lines=37,37

```
 (> crt_price min_crt_price)

 crt_price = 101 *  10^10  / 100_999 =  10000099 > min_crt_price = 10^7 

```

https://cantina.xyz/code/5ab72155-5482-4e94-9a5a-883d95acc729/managedao.py?lines=65,65

```
   10_000_000,  # recharge auction min crt price (equiv to 0.001 BYC per CRT)
```


After this, the `recharge_auction` coin from step 1 is spent and re-created as a new coin with:
```
my_amount = 101 
LAST_BID contains current_timestamp = T_prev_block - 599
```

**Step 3:** In the same spend bundle and block, the attacker calls `recharge_settle.clsp` operation with:

- `current_timestamp` = `T_prev_block + MAX_TX_BLOCK_TIME - 1` = `T_prev_block + 119`

The condition will pass:
```clsp
(> (- current_timestamp timestamp) BID_TTL)
```

Because:
```
current_timestamp = T_prev_block + 119
timestamp = T_prev_block - 599
BID_TTL = 300

(- current_timestamp timestamp) = 119 + 599 = 718 > BID_TTL = 300
```

**After step 3:**
- The `recharge_auction` coin from step 2 is spent
- The BYC amount of 101 is distributed to the Treasury 
- The auction is settled and `100_999` CRT tokens are minted for the attacker 

These 3 transactions can be bundled into 1 spend bundle in 1 block. The attacker likely wants to execute all transactions in 1 spend bundle to avoid keepers intervening and blocking the attack.

This attack breaks the security guarantee that an auction will remain open for `BID_TTL` seconds after the last bid, breaks competitive bidding.

## Severity

### Impact Explanation: **Critical**

The impact of this vulnerability is **Critical**:

1. **Breaks Core Functionality:** The `BID_TTL` is a core component of the auction mechanism, designed to ensure fair price discovery. Bypassing it means the recharge auction doesn't function as intended. An attacker can win an auction without giving other participants a fair chance to outbid them.

2. **Unfair Acquisition of CRT Tokens:** The attacker can consistently mint CRT tokens with minimum price. 

3. **Market Manipulation Potential:** If repeated, this attack could affect the CRT token supply and pricing mechanisms, potentially impacting the broader protocol ecosystem. 

### Likelihood Explanation: **High**

The likelihood of this vulnerability being exploited is **High**:

- The attack can be performed by any user participating in the auction and does not require special privileges beyond constructing valid transactions
- The attack results in direct profit for the attacker (acquiring valuable CRT tokens at minimal cost)
- The technical complexity is moderate and the attack vector is reproducible

The POC just show the minimum value, but the attacker can mint big amount of CRT at minimum price to gain profit. But to prove the bug, the POC is enough. 

**Overall Severity: Critical Impact × High Likelihood = Critical**

## Proof of Concept

A conceptual PoC is described below:

- `BID_TTL` is 300 seconds as configured by the protocol
- `T_prev_block` is the timestamp of the block prior to the one including the spend

**Attack Steps:**

Pre-condition: The treasury amount is below the Treasury Minimum 

In a spend bundle, the attacker execute 3 below transactions. 


1. **Attacker constructs a `recharge_start_auction` transaction:**
   - Triggers a new recharge auction   

2. **Attacker constructs a `recharge_bid` transaction:**
   - The solution includes `current_timestamp_bid = T_prev_block - (5 * 120) + 1 = T_prev_block - 599`
   - `bid_byc_amount` = `101`
   - `crt_bid_amount` = `100_999` 
   - `LAST_BID.timestamp` becomes `T_prev_block - 599`

3. **Attacker constructs a `recharge_settle` transaction:**
   - The solution includes `current_timestamp = T_prev_block + 119`
   - The puzzle calculates `delta = current_timestamp - LAST_BID.timestamp`
   - `delta = (T_prev_block + 119) - (T_prev_block - 599) = 718`
   - The condition `(> delta BID_TTL)` becomes `(> 718 300)`, which is true
   - The auction is settled and 
   - The BYC amount of 101 is distributed to the Treasury 
   - The auction is settled and `100_999` CRT tokens are minted for the attacker 

Below sequence diagram illustrates this attack:

```mermaid
sequenceDiagram
    actor Attacker    
    participant RechargeAuction as RechargeAuction 

    Note over Attacker: All transactions are in the same spend bundle in the same block B1

    Note over RechargeAuction: BID_TTL = 300s, MAX_TX_BLOCK_TIME = 120s. <br/> Max current_timestamp delta = 720s.

    Attacker->>RechargeAuction: 1. Submits 'Recharge Start Auction' Transaction (targets Block B1)
    RechargeAuction->>RechargeAuction: Executes Start Auction Transaction   

    
    Attacker->>RechargeAuction: 2. Submits 'Recharge Bid' Transaction (targets Block B1)
    RechargeAuction->>RechargeAuction: Executes Bid Transaction
    
    Note right of RechargeAuction: Attacker provides solution with <br/> current_timestamp_bid = T_prev_block - 599s <br/> bid_byc_amount = 101  <br/> crt_bid_amount = 100_999
    
    RechargeAuction-->>RechargeAuction: Bid successful. <br/> LAST_BID.timestamp = T_prev_block - 599s. <br/> 
   
    Attacker->>RechargeAuction: 3. Submits 'Settle' Transaction (targets Block B1)
    RechargeAuction->>RechargeAuction: Executes Settle Transaction
    
    Note right of RechargeAuction: Attacker provides solution with <br/> current_timestamp_settle = T_prev_block + 119s <br/> 
    
    RechargeAuction->>RechargeAuction: Calculates effective_elapsed_time = <br/> current_timestamp_settle - LAST_BID.timestamp
    
    Note right of RechargeAuction: <br/> effective_elapsed_time = (T_prev_block + 119) - (T_prev_block - 599) = 718s.
    RechargeAuction->>RechargeAuction: Checks condition: <br/> effective_elapsed_time > BID_TTL <br/> (718s > 300s) -> TRUE
    
    RechargeAuction-->>RechargeAuction: Settle successful. Auction ends prematurely. 
    
    RechargeAuction-->>Attacker: Auction settled. Attacker wins. <br/> Distributed 101 BYC to Treasury. Mint 100_999 CRT tokens to attacker

    Note over RechargeAuction: Actual time passed (block time) is 0 < BID_TTL. <br/> BID_TTL was effectively bypassed.

``` 


____________

Confirmed: https://cantina.xyz/code/7d650b99-8a40-49d1-9b65-2b060accfbb7/findings/46 