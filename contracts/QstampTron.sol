// Copyright 2026 Quantova Inc
// SPDX-License-Identifier: Apache-2.0 OR MIT
pragma solidity 0.8.23;

// Qstamp anchor for the TRON Virtual Machine. It records a post quantum content
// commitment as an event so off chain content can later be proven to have
// existed unchanged at or before a block time. Only the 32 byte commitment is
// written, never the content. The contract holds no state, no funds, no owner
// and no upgrade path, so there is nothing to drain, pause or replace.
contract QstampTron {
    event Stamped(address indexed signer, bytes32 commitment, uint64 kind);

    event StampedUntil(
        address indexed signer,
        bytes32 commitment,
        uint64 kind,
        uint64 deadline
    );

    function stamp(bytes32 commitment, uint64 kind) external {
        emit Stamped(msg.sender, commitment, kind);
    }

    function stampUntil(bytes32 commitment, uint64 kind, uint64 deadline) external {
        require(block.timestamp <= deadline, "qstamp deadline passed");
        emit StampedUntil(msg.sender, commitment, kind, deadline);
    }
}
