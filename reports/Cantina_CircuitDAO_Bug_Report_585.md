# Short Title

Attackers can cause winner of Recharge Auction Settlement to loose money by paying them Fake CRT Tokens

## Summary

The `recharge_settle.clsp` puzzle, which finalizes a recharge auction, allows the `crt_tail_hash` to be provided insecurely as part of the solution. This tail hash determines the asset type of the reward tokens (CRT) issued to the auction winner. Since this input is not validated against a committed value, an attacker can specify the `crt_tail_hash` of a worthless, self-created token. This leads to the attack where the winner's legitimate BYC bid is sent to the DAO treasury, but the attacker send the winner fake CRT tokens in return. The vulnerability undermines the economic security of the auction mechanism, causing direct financial loss to winners of Recharge Auction and damaging trust in the protocol.

## Finding Description

Users can participate in the `recharge_auction` bidding to lock their BYC `byc_bid_amount` to mint (issue) `crt_bid_amount` CRT token amount. The `recharge_settle.clsp` puzzle is responsible for settling a completed recharge auction. The process involves transferring the winner's BYC `byc_bid_amount` to the treasury and issuing `crt_bid_amount` CRT Token to the winner. (Ref: https://docs.circuitdao.com/technical-manual/recharge-auction)

The vulnerability lies in how the puzzle identifies the CRT token to be issued. The `crt_tail_hash` parameter is taken directly from the solution provided by the party settling the auction. This can be seen in the function signature and its usage:

https://cantina.xyz/code/7d650b99-8a40-49d1-9b65-2b060accfbb7/circuit_puzzles/programs/recharge_settle.clsp?lines=16,16

```chialisp
(mod (
    ; ... curried params ...
    (
      current_timestamp
      treasury_coins
      funding_coin_info
      target_puzzle_hash
      crt_tail_hash ; <-- @audit-issue Unvalidated input from solution
    )
  )
```
This `crt_tail_hash` is taken from [`op_args` in solution](https://cantina.xyz/code/7d650b99-8a40-49d1-9b65-2b060accfbb7/circuit_puzzles/recharge_auction.clsp?lines=22,22) provided for operation `recharge_settle.clsp`. Notice that there is no validation in `recharge_auction.clsp` . 

https://cantina.xyz/code/7d650b99-8a40-49d1-9b65-2b060accfbb7/circuit_puzzles/recharge_auction.clsp?lines=22,22

```
(mod (OPERATIONS BYC_TAIL_MOD_HASH
      MOD_HASH STATUTES_STRUCT LAUNCHER_ID AUCTION_PARAMS LAST_BID
      lineage_proof operation input_conditions . op_args) ; @note <--- solution in op_args parameters 


// Code snippet 

      (a
        operation
        (list
          (list MOD_HASH STATUTES_STRUCT byc_tail_hash LAUNCHER_ID AUCTION_PARAMS LAST_BID)
          lineage_proof input_conditions op_args ; @note <--  op_args used as solution in `recharge_settle.clsp`
        ) 
      )
)
```

This `crt_tail_hash` is then used to compute the `funding_coin_id`, which is the coin that will receive the message to mint the CRT tokens.

https://cantina.xyz/code/7d650b99-8a40-49d1-9b65-2b060accfbb7/circuit_puzzles/programs/recharge_settle.clsp?lines=31,39

```chialisp

funding_coin_id (calculate-coin-id
      (f funding_coin_info) ; Parent ID of funding coin
      (curry_hashes CAT_MOD_HASH
        (sha256 ONE CAT_MOD_HASH)
        (sha256 ONE crt_tail_hash) ; <-- @audit-issue Unvalidated crt_tail_hash from solution is used here
        RUN_TAIL_MOD_HASH
      )
      (r funding_coin_info)
    )
```
There is no assertion to check if the provided `crt_tail_hash` matches the legitimate CRT's TAIL hash. The correct tail hash should be a constant value committed to the puzzle by being curried in at creation time.

Because this check is missing, attackers can settle the auction and trick the coin into sending a minting request for a different, attacker-controlled asset. 

Since the action to settle the auction is permissionless, intended to be run by keepers (Ref: Code and https://docs.circuitdao.com/technical-manual/recharge-auction#operations) so the attacker can use bigger fees to incentivise Chia farmers to include his spend bundle in the block.

**The result is the winner of the auction does not receive the expected genuine CRT Token, but lost his BYC token, breaking the core incentive of the auction.**

## Severity

### Impact Explanation: Critical

The impact of this vulnerability is **Critical**:

1.   Loss of User Funds: A vulnerability that could lead to user funds being stolen or lost. 

 This bug causes the winners to receive worthless fake CRT token, so they lost their BYC for worthless tokens. 

2.  Breaks Core Functionality: Causes a failure in fundamental protocol operations (incl governance operations)

The vulnerability breaks the recharge auction's reward mechanism, which is critical for the DAO's tokenomics and for incentivizing user participation. It erodes trust and makes the auction system unusable.


### Likelihood Explanation: High

The likelihood of this vulnerability being exploited is **High**:

*   **Prerequisites:** The only prerequisite is for a recharge auction to conclude. The settlement function is permissionless and can be called by anyone.

*   **Technical Complexity:** The attack is simple to execute. An attacker only needs to create a new fake CRT with a fake tail hash and then craft a solution for the `recharge_settle` puzzle, which is a straightforward process for a knowledgeable attacker.

*   **Motivation:** The motivation for the attack could be to damage the protocol's reputation, harm users (the winner), and disrupt the DAO's operations.

So for this attack, the attackers can cause panic and dump the CRT price as users lost their trust in Circuit DAO. 

**Overall Severity: Critical Impact × High Likelihood = Critical**

## Recommendations

To fix this vulnerability, the `crt_tail_hash` must not be a user-provided input in the solution. It should be an immutable, trusted value. The recommended approach is to include the correct `CRT_TAIL_HASH` curried in the `recharge_settle.clsp` , similar to the curried `TREASURY_MOD_HASH` in this puzzle. 


## Proof of Concept (Conceptual)

The attack can be performed by any user once an auction has finished.

### Attack Scenario

1.  Alice, a legitimate user, participates in a recharge auction and places the winning bid with her BYC tokens.

2.  The auction's bidding period expires. Alice's BYC is now locked in the auction coin, waiting for settlement.

3.  Bob, an attacker, creates his own worthless Chia Asset Token, which we'll call "FAKE_CRT". He now has the TAIL hash for this token.

4.  Bob calls the `recharge_settle` operation on the auction coin. In the solution he provides, he includes the TAIL hash of his FAKE_CRT instead of the real CRT.

5.  The `recharge_settle` puzzle executes:
    *   It successfully verifies that the auction has ended.
    *   It consumes the auction coin containing Alice's BYC.
    *   It creates spend conditions to send Alice's BYC to the DAO treasury.
    *   It creates a `SEND_MESSAGE` condition to a `funding_coin` whose identity is calculated using the FAKE_CRT TAIL hash. This message instructs the fake funding coin to mint FAKE_CRT for Alice.

6.  **Result**: The transaction succeeds. Alice's BYC is gone, transferred to the treasury. She receives worthless FAKE_CRT tokens. Alice has lost her funds.

Below is a sequence diagram illustrating this attack:

```mermaid
sequenceDiagram
    participant Alice as "Alice (Auction Winner)"
    participant Attacker as "Attacker (Bob)"
    participant RechargeAuction 
    participant Treasury as "DAO Treasury"
    participant FakeCRTMinter as "Fake CRT Minter"
    participant RealCRTMinter as "Real CRT Minter (Ignored)"

    Alice->>+RechargeAuction: 1. Wins auction with BYC bid `recharge_bid`
    RechargeAuction-->>-Alice: Auction ends, Alice wins and awaiting settlement

    Attacker->>Attacker: 2. Creates a fake CAT (FAKE_CRT) and gets its TAIL hash

    Note over Attacker, RechargeAuction: Attacker prepares a solution for settlement <br> using the FAKE_CRT TAIL hash

    Attacker->>+RechargeAuction: 3. Spends Recharge Auction Coin with malicious solution `recharge_settle`
    RechargeAuction->>Treasury: 4. Transfers Alice's BYC to Treasury
    RechargeAuction->>FakeCRTMinter: 5. Sends message to issue FAKE_CRT to Alice
    RechargeAuction-->>-Attacker: Settlement transaction is confirmed

    FakeCRTMinter->>Alice: 6. Mints worthless FAKE_CRT for Alice

    Note right of Alice: Alice lost her BYC and received fake tokens. <br> The real CRT was never minted.
```


Confirmed: https://cantina.xyz/code/7d650b99-8a40-49d1-9b65-2b060accfbb7/findings/46 