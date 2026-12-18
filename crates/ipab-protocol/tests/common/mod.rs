#![allow(dead_code)]

//! Shared deterministic fixtures for `ipab-protocol` TDD integration tests.

pub const CID_EMPTY_FILE: &str = "bafybeif7ztnhq65lumvvtr4ekcwd2ifwgm3awq4zfr3srh462rwyinlb4y";
pub const CID_FILE_1: &str = "bafybeiatqrf5qpcdvxj4bh574zy2fjx6u373pnxb3jhnus4mtodpg4w4f4";
pub const CID_DIR_UTF8: &str = "bafybeid24s36f4da6pfcadpyzmnqgg5fscrbygy7x46hjenre73uttiykm";
pub const CID_TID_JSON: &str = "bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am";
pub const CID_MANIFEST: &str = "bafybeibn4kqw2xqxpzbsy64oqjrjel2i4u77lpd5ykeaq3k3ntdgzhsbwq";
pub const CID_RAW_EMPTY: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

pub const UUID_V4_A: &str = "00000000-0000-4000-8000-000000000001";
pub const UUID_V4_B: &str = "00000000-0000-4000-8000-000000000002";
pub const UUID_V4_C: &str = "8fd8b5c7-0077-4211-b79e-c54f82434f06";
pub const UUID_BOOT: &str = "93aaddbe-cd94-45ca-9bb2-b25d13b792b9";
pub const UUID_V1_NON_V4: &str = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";

pub const TIME_VALID: &str = "2026-12-19T02:08:40.728Z";
pub const TIME_LEAP: &str = "2024-02-29T23:59:59.999Z";

pub const CURSOR_0: &str = "93aaddbe-cd94-45ca-9bb2-b25d13b792b9:0";
pub const CURSOR_42: &str = "93aaddbe-cd94-45ca-9bb2-b25d13b792b9:42";
pub const CURSOR_100: &str = "93aaddbe-cd94-45ca-9bb2-b25d13b792b9:100";
pub const CURSOR_MAX: &str = "93aaddbe-cd94-45ca-9bb2-b25d13b792b9:18446744073709551615";
pub const CURSOR_OTHER_BOOT: &str = "8fd8b5c7-0077-4211-b79e-c54f82434f06:42";

pub const KEY_ID_ROOT: &str = "1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y";
pub const KEY_ID_A: &str = "AkXIZFzonb59ZmGwyKgi3H3BwMi6amevqdKQiLZhdtc";
pub const KEY_ID_B: &str = "WeVHjIQTOLKu-P74oC-WL-MNn_sLM5CvrzuMjDFC3-s";
pub const JWK_X_A: &str = "Kay64UG8yvCyLhqU000LxzYeUm0L_hLIl5S8kyKWbdc";
pub const JWK_X_B: &str = "JUO5L_EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0";
pub const BARRIER_EMPTY: &str = "ZD1UNxBCluIdkG7LFbLJatJ48gz8SvU7Ertgab2FNyY";

pub const JWS_ROSTER_INITIAL: &str = "eyJhbGciOiJFZERTQSIsImtpZCI6IjFJRzJ0TUg3SjJ3Ykpabk9mOExKelFpdEtmN0xNdm9BRWxzdURNVk01NFkiLCJ0eXAiOiJpcGFiLXJvc3Rlci12MStqd3MifQ.eyJyb290IjoiMUlHMnRNSDdKMndiSlpuT2Y4TEp6UWl0S2Y3TE12b0FFbHN1RE1WTTU0WSIsImdlbmVyYXRpb24iOiIxIiwiZXBvY2giOiIxIiwibWVtYmVycyI6W3siZGV2aWNlSWQiOiIwMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLCJrZXkiOnsia3R5IjoiT0tQIiwiY3J2IjoiRWQyNTUxOSIsIngiOiJLYXk2NFVHOHl2Q3lMaHFVMDAwTHh6WWVVbTBMX2hMSWw1UzhreUtXYmRjIn19XX0.npjrHLMXo-Ps9LHJqugMteeP2Xs9uHANw_Jg_-VoUt9UtbaFm_a1aEpeDNBNArYy5sybUMS13GQmrg-6oo5eBQ";
pub const JWS_DECISION_APPROVE: &str = "eyJhbGciOiJFZERTQSIsImtpZCI6IkFrWElaRnpvbmI1OVptR3d5S2dpM0gzQndNaTZhbWV2cWRLUWlMWmhkdGMiLCJ0eXAiOiJpcGFiLWRlY2lzaW9uLXYxK2p3cyJ9.eyJyb290IjoiMUlHMnRNSDdKMndiSlpuT2Y4TEp6UWl0S2Y3TE12b0FFbHN1RE1WTTU0WSIsImVwb2NoIjoiMSIsImFwcENpZCI6ImJhZnliZWlkMjRzMzZmNGRhNnBmY2FkcHl6bW5xZ2c1ZnNjcmJ5Z3k3eDQ2aGplbnJlNzN1dHRpeWttIiwiZGV2aWNlSWQiOm51bGwsImFjdGlvbiI6ImFwcHJvdmUiLCJjb3VudGVyIjoiMSIsImJhcnJpZXIiOiJaRDFVTnhCQ2x1SWRrRzdMRmJMSmF0SjQ4Z3o4U3ZVN0VydGdhYjJGTnlZIn0.bFDtK6rFPfDYgF_bijXhXgq8eFyNL6XKmh7KfHwXddWXVxe7ZyNF5LKp1U5nzncnJPRQzwBm-s19TkrOCbhZCA";
