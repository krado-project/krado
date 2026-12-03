//! The seed-schedule constants must equal the consensus parameters (05 §5.1).

#[test]
fn rx_constants_match_consensus_params() {
    assert_eq!(kd_pow::RX_EPOCH, kd_consensus::params::RX_EPOCH);
    assert_eq!(kd_pow::RX_LAG, kd_consensus::params::RX_LAG);
}
