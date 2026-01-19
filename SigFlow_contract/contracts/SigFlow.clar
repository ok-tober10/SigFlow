;; title: SigFlow
;; version: 1.0.0
;; summary: A reputation scoring system for multisig signers
;; description: SigFlow scores multisig signers on reliability and responsiveness,
;;              issuing reputation tokens used for decentralized key management.

;; ============================================
;; TRAITS
;; ============================================

;; ============================================
;; TOKEN DEFINITIONS
;; ============================================

;; SIP-010 fungible token for reputation
(define-fungible-token sigflow-reputation)

;; ============================================
;; CONSTANTS
;; ============================================

;; Error codes
(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-SIGNER-NOT-FOUND (err u101))
(define-constant ERR-MULTISIG-NOT-FOUND (err u102))
(define-constant ERR-ALREADY-REGISTERED (err u103))
(define-constant ERR-INVALID-SCORE (err u104))
(define-constant ERR-SIGNER-NOT-IN-MULTISIG (err u105))
(define-constant ERR-REQUEST-NOT-FOUND (err u106))
(define-constant ERR-REQUEST-EXPIRED (err u107))
(define-constant ERR-ALREADY-RESPONDED (err u108))
(define-constant ERR-SELF-REPORT (err u109))
(define-constant ERR-MULTISIG-EXISTS (err u110))

;; Scoring constants
(define-constant INITIAL-SCORE u500)           ;; Starting reputation score (out of 1000)
(define-constant MAX-SCORE u1000)              ;; Maximum reputation score
(define-constant MIN-SCORE u0)                 ;; Minimum reputation score
(define-constant RESPONSE-BONUS u10)           ;; Points for timely response
(define-constant LATE-PENALTY u5)              ;; Penalty for late response
(define-constant NO-RESPONSE-PENALTY u20)      ;; Penalty for no response
(define-constant RELIABILITY-BONUS u15)        ;; Bonus for consistent reliability
(define-constant REQUEST-TIMEOUT u144)         ;; ~24 hours in blocks (10 min/block)

;; Token rewards
(define-constant TOKENS-PER-RESPONSE u100)     ;; Tokens earned per timely response
(define-constant TOKENS-PER-RELIABILITY u50)   ;; Bonus tokens for high reliability

;; ============================================
;; DATA VARIABLES
;; ============================================

;; Contract owner
(define-data-var contract-owner principal tx-sender)

;; Counters for IDs
(define-data-var multisig-nonce uint u0)
(define-data-var request-nonce uint u0)

;; ============================================
;; DATA MAPS
;; ============================================

;; Signer profile with reputation metrics
(define-map signers
    principal
    {
        score: uint,                    ;; Current reputation score (0-1000)
        total-requests: uint,           ;; Total signing requests received
        timely-responses: uint,         ;; Responses within timeout
        late-responses: uint,           ;; Responses after timeout
        missed-responses: uint,         ;; No response given
        registered-at: uint,            ;; Block height of registration
        last-active: uint               ;; Last activity block height
    }
)

;; Multisig wallet configuration
(define-map multisigs
    uint
    {
        name: (string-ascii 64),
        owner: principal,
        required-signers: uint,         ;; M of N required
        total-signers: uint,
        created-at: uint
    }
)

;; Mapping of multisig ID to list of signers (using index)
(define-map multisig-signers
    { multisig-id: uint, index: uint }
    principal
)

;; Check if a signer is part of a multisig
(define-map signer-in-multisig
    { multisig-id: uint, signer: principal }
    bool
)

;; Signing requests
(define-map signing-requests
    uint
    {
        multisig-id: uint,
        requester: principal,
        description: (string-ascii 256),
        created-at: uint,
        expires-at: uint,
        is-active: bool
    }
)

;; Track individual signer responses to requests
(define-map request-responses
    { request-id: uint, signer: principal }
    {
        responded: bool,
        response-block: uint,
        was-timely: bool
    }
)

;; ============================================
;; PRIVATE FUNCTIONS
;; ============================================

;; Check if caller is contract owner
(define-private (is-owner)
    (is-eq tx-sender (var-get contract-owner))
)

;; Calculate new score with bounds checking
(define-private (calculate-new-score (current-score uint) (adjustment int) (is-increase bool))
    (if is-increase
        (if (> (+ current-score (to-uint adjustment)) MAX-SCORE)
            MAX-SCORE
            (+ current-score (to-uint adjustment))
        )
        (if (> (to-uint adjustment) current-score)
            MIN-SCORE
            (- current-score (to-uint adjustment))
        )
    )
)

;; Award reputation tokens based on performance
(define-private (award-tokens (recipient principal) (amount uint))
    (ft-mint? sigflow-reputation amount recipient)
)

;; ============================================
;; PUBLIC FUNCTIONS
;; ============================================

;; Register as a signer
(define-public (register-signer)
    (let
        (
            (caller tx-sender)
        )
        (asserts! (is-none (map-get? signers caller)) ERR-ALREADY-REGISTERED)
        (map-set signers caller {
            score: INITIAL-SCORE,
            total-requests: u0,
            timely-responses: u0,
            late-responses: u0,
            missed-responses: u0,
            registered-at: stacks-block-height,
            last-active: stacks-block-height
        })
        (ok true)
    )
)

;; Create a new multisig wallet configuration
(define-public (create-multisig (name (string-ascii 64)) (required-signers uint) (signer-list (list 10 principal)))
    (let
        (
            (multisig-id (+ (var-get multisig-nonce) u1))
            (total-signers (len signer-list))
        )
        (asserts! (>= total-signers required-signers) ERR-INVALID-SCORE)
        (asserts! (> required-signers u0) ERR-INVALID-SCORE)

        ;; Create multisig
        (map-set multisigs multisig-id {
            name: name,
            owner: tx-sender,
            required-signers: required-signers,
            total-signers: total-signers,
            created-at: stacks-block-height
        })

        ;; Add signers to multisig
        (var-set multisig-nonce multisig-id)
        (ok multisig-id)
    )
)

;; Add a signer to a multisig (only owner)
(define-public (add-signer-to-multisig (multisig-id uint) (signer principal) (index uint))
    (let
        (
            (multisig (unwrap! (map-get? multisigs multisig-id) ERR-MULTISIG-NOT-FOUND))
        )
        (asserts! (is-eq tx-sender (get owner multisig)) ERR-NOT-AUTHORIZED)
        (asserts! (is-some (map-get? signers signer)) ERR-SIGNER-NOT-FOUND)

        (map-set multisig-signers { multisig-id: multisig-id, index: index } signer)
        (map-set signer-in-multisig { multisig-id: multisig-id, signer: signer } true)
        (ok true)
    )
)

;; Create a signing request
(define-public (create-signing-request (multisig-id uint) (description (string-ascii 256)))
    (let
        (
            (request-id (+ (var-get request-nonce) u1))
            (multisig (unwrap! (map-get? multisigs multisig-id) ERR-MULTISIG-NOT-FOUND))
        )
        (map-set signing-requests request-id {
            multisig-id: multisig-id,
            requester: tx-sender,
            description: description,
            created-at: stacks-block-height,
            expires-at: (+ stacks-block-height REQUEST-TIMEOUT),
            is-active: true
        })
        (var-set request-nonce request-id)
        (ok request-id)
    )
)

;; Respond to a signing request
(define-public (respond-to-request (request-id uint))
    (let
        (
            (request (unwrap! (map-get? signing-requests request-id) ERR-REQUEST-NOT-FOUND))
            (signer-data (unwrap! (map-get? signers tx-sender) ERR-SIGNER-NOT-FOUND))
            (multisig-id (get multisig-id request))
            (is-member (default-to false (map-get? signer-in-multisig { multisig-id: multisig-id, signer: tx-sender })))
            (current-block stacks-block-height)
            (is-timely (<= current-block (get expires-at request)))
            (response-exists (map-get? request-responses { request-id: request-id, signer: tx-sender }))
        )
        ;; Validations
        (asserts! (get is-active request) ERR-REQUEST-EXPIRED)
        (asserts! is-member ERR-SIGNER-NOT-IN-MULTISIG)
        (asserts! (is-none response-exists) ERR-ALREADY-RESPONDED)

        ;; Record response
        (map-set request-responses { request-id: request-id, signer: tx-sender } {
            responded: true,
            response-block: current-block,
            was-timely: is-timely
        })

        ;; Update signer stats and score
        (let
            (
                (new-timely (if is-timely (+ (get timely-responses signer-data) u1) (get timely-responses signer-data)))
                (new-late (if is-timely (get late-responses signer-data) (+ (get late-responses signer-data) u1)))
                (new-score (if is-timely
                    (calculate-new-score (get score signer-data) (to-int RESPONSE-BONUS) true)
                    (calculate-new-score (get score signer-data) (to-int LATE-PENALTY) false)
                ))
            )
            (map-set signers tx-sender {
                score: new-score,
                total-requests: (+ (get total-requests signer-data) u1),
                timely-responses: new-timely,
                late-responses: new-late,
                missed-responses: (get missed-responses signer-data),
                registered-at: (get registered-at signer-data),
                last-active: current-block
            })

            ;; Award tokens for timely response
            (if is-timely
                (try! (award-tokens tx-sender TOKENS-PER-RESPONSE))
                true
            )
        )

        (ok true)
    )
)

;; Report a missed response (can be called by multisig owner after timeout)
(define-public (report-missed-response (request-id uint) (signer principal))
    (let
        (
            (request (unwrap! (map-get? signing-requests request-id) ERR-REQUEST-NOT-FOUND))
            (signer-data (unwrap! (map-get? signers signer) ERR-SIGNER-NOT-FOUND))
            (multisig (unwrap! (map-get? multisigs (get multisig-id request)) ERR-MULTISIG-NOT-FOUND))
            (response-exists (map-get? request-responses { request-id: request-id, signer: signer }))
        )
        ;; Validations
        (asserts! (is-eq tx-sender (get owner multisig)) ERR-NOT-AUTHORIZED)
        (asserts! (not (is-eq tx-sender signer)) ERR-SELF-REPORT)
        (asserts! (> stacks-block-height (get expires-at request)) ERR-REQUEST-NOT-FOUND)
        (asserts! (is-none response-exists) ERR-ALREADY-RESPONDED)

        ;; Record as missed
        (map-set request-responses { request-id: request-id, signer: signer } {
            responded: false,
            response-block: u0,
            was-timely: false
        })

        ;; Update signer stats with penalty
        (map-set signers signer {
            score: (calculate-new-score (get score signer-data) (to-int NO-RESPONSE-PENALTY) false),
            total-requests: (+ (get total-requests signer-data) u1),
            timely-responses: (get timely-responses signer-data),
            late-responses: (get late-responses signer-data),
            missed-responses: (+ (get missed-responses signer-data) u1),
            registered-at: (get registered-at signer-data),
            last-active: (get last-active signer-data)
        })

        (ok true)
    )
)

;; Close a signing request
(define-public (close-request (request-id uint))
    (let
        (
            (request (unwrap! (map-get? signing-requests request-id) ERR-REQUEST-NOT-FOUND))
        )
        (asserts! (is-eq tx-sender (get requester request)) ERR-NOT-AUTHORIZED)

        (map-set signing-requests request-id (merge request { is-active: false }))
        (ok true)
    )
)

;; Award reliability bonus (owner only, for consistently reliable signers)
(define-public (award-reliability-bonus (signer principal))
    (let
        (
            (signer-data (unwrap! (map-get? signers signer) ERR-SIGNER-NOT-FOUND))
            (total (get total-requests signer-data))
            (timely (get timely-responses signer-data))
        )
        (asserts! (is-owner) ERR-NOT-AUTHORIZED)
        (asserts! (> total u0) ERR-INVALID-SCORE)

        ;; Award if 90%+ timely response rate and at least 10 requests
        (asserts! (and (>= total u10) (>= (* timely u100) (* total u90))) ERR-INVALID-SCORE)

        (map-set signers signer (merge signer-data {
            score: (calculate-new-score (get score signer-data) (to-int RELIABILITY-BONUS) true)
        }))
        (try! (award-tokens signer TOKENS-PER-RELIABILITY))
        (ok true)
    )
)

;; Transfer contract ownership
(define-public (transfer-ownership (new-owner principal))
    (begin
        (asserts! (is-owner) ERR-NOT-AUTHORIZED)
        (var-set contract-owner new-owner)
        (ok true)
    )
)

;; ============================================
;; READ-ONLY FUNCTIONS
;; ============================================

;; Get signer profile
(define-read-only (get-signer (signer principal))
    (map-get? signers signer)
)

;; Get signer reputation score
(define-read-only (get-reputation-score (signer principal))
    (match (map-get? signers signer)
        signer-data (ok (get score signer-data))
        ERR-SIGNER-NOT-FOUND
    )
)

;; Get signer reliability percentage (0-100)
(define-read-only (get-reliability-percentage (signer principal))
    (match (map-get? signers signer)
        signer-data
            (let
                (
                    (total (get total-requests signer-data))
                    (timely (get timely-responses signer-data))
                )
                (ok (if (> total u0)
                    (/ (* timely u100) total)
                    u100
                ))
            )
        ERR-SIGNER-NOT-FOUND
    )
)

;; Get multisig details
(define-read-only (get-multisig (multisig-id uint))
    (map-get? multisigs multisig-id)
)

;; Get signing request details
(define-read-only (get-signing-request (request-id uint))
    (map-get? signing-requests request-id)
)

;; Check if signer is in multisig
(define-read-only (is-signer-in-multisig (multisig-id uint) (signer principal))
    (default-to false (map-get? signer-in-multisig { multisig-id: multisig-id, signer: signer }))
)

;; Get response for a request
(define-read-only (get-response (request-id uint) (signer principal))
    (map-get? request-responses { request-id: request-id, signer: signer })
)

;; Get token balance
(define-read-only (get-balance (account principal))
    (ok (ft-get-balance sigflow-reputation account))
)

;; Get token name
(define-read-only (get-name)
    (ok "SigFlow Reputation Token")
)

;; Get token symbol
(define-read-only (get-symbol)
    (ok "SIGFLOW")
)

;; Get token decimals
(define-read-only (get-decimals)
    (ok u0)
)

;; Get total token supply
(define-read-only (get-total-supply)
    (ok (ft-get-supply sigflow-reputation))
)

;; Get contract owner
(define-read-only (get-contract-owner)
    (var-get contract-owner)
)

;; Check if request is still active
(define-read-only (is-request-active (request-id uint))
    (match (map-get? signing-requests request-id)
        request (and (get is-active request) (<= stacks-block-height (get expires-at request)))
        false
    )
)
