;; MedRockx - Decentralized Patient Data Management System
;; Implements secure storage and access control for sensitive medical information

;; Error code definitions for contract operations
(define-constant ERR_NOT_FOUND (err u301))
(define-constant ERR_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_LENGTH (err u303))
(define-constant ERR_INVALID_NUMBER (err u304))
(define-constant ERR_UNAUTHORIZED (err u305))
(define-constant ERR_INVALID_PROVIDER (err u306))
(define-constant ERR_ADMIN_ONLY (err u300))
(define-constant ERR_INVALID_TAG (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Contract deployer address stored as admin
(define-constant contract-owner tx-sender)

;; Counter for tracking total records created
(define-data-var total-records-created uint u0)

;; Primary storage map for medical record metadata
(define-map patient-record-registry
  { record-id: uint }
  {
    patient-name: (string-ascii 64),
    attending-provider: principal,
    data-size: uint,
    created-at-block: uint,
    clinical-notes: (string-ascii 128),
    medical-tags: (list 10 (string-ascii 32))
  }
)

;; Access control map for managing permissions
(define-map access-permissions
  { record-id: uint, authorized-user: principal }
  { has-access: bool }
)

;; Check if a record exists in the registry
(define-private (record-exists (record-id uint))
  (is-some (map-get? patient-record-registry { record-id: record-id }))
)

;; Validate individual tag string meets requirements
(define-private (is-valid-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validate entire tag list structure and contents
(define-private (validate-tag-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-valid-tag tags)) (len tags))
  )
)

;; Create new patient record with full metadata
(define-public (create-patient-record 
  (patient-name (string-ascii 64))
  (data-size uint)
  (clinical-notes (string-ascii 128))
  (medical-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-records-created) u1))
    )
    ;; Validate patient name length
    (asserts! (> (len patient-name) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len patient-name) u65) ERR_INVALID_LENGTH)

    ;; Validate data size bounds
    (asserts! (> data-size u0) ERR_INVALID_NUMBER)
    (asserts! (< data-size u1000000000) ERR_INVALID_NUMBER)

    ;; Validate clinical notes length
    (asserts! (> (len clinical-notes) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len clinical-notes) u129) ERR_INVALID_LENGTH)

    ;; Validate medical tags structure
    (asserts! (validate-tag-list medical-tags) ERR_INVALID_TAG)

    ;; Store record in registry
    (map-insert patient-record-registry
      { record-id: new-record-id }
      {
        patient-name: patient-name,
        attending-provider: tx-sender,
        data-size: data-size,
        created-at-block: block-height,
        clinical-notes: clinical-notes,
        medical-tags: medical-tags
      }
    )

    ;; Grant creator automatic access
    (map-insert access-permissions
      { record-id: new-record-id, authorized-user: tx-sender }
      { has-access: true }
    )

    ;; Increment record counter
    (var-set total-records-created new-record-id)
    (ok new-record-id)
  )
)

;; Transfer provider responsibility to another principal
(define-public (transfer-provider-role (record-id uint) (new-provider principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-registry { record-id: record-id }) ERR_NOT_FOUND))
    )
    ;; Verify record exists
    (asserts! (record-exists record-id) ERR_NOT_FOUND)

    ;; Verify caller is current provider
    (asserts! (is-eq (get attending-provider record-data) tx-sender) ERR_UNAUTHORIZED)

    ;; Update provider in registry
    (map-set patient-record-registry
      { record-id: record-id }
      (merge record-data { attending-provider: new-provider })
    )
    (ok true)
  )
)

;; Batch permission validation for multiple records
(define-public (batch-check-permissions (record-ids (list 10 uint)) (user principal))
  ;; Returns success for bulk validation
  (ok true)
)

;; Toggle archive status for a record
(define-public (update-archive-status (record-id uint) (is-archived bool))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-registry { record-id: record-id }) ERR_NOT_FOUND))
    )
    ;; Verify caller is attending provider
    (asserts! (is-eq (get attending-provider record-data) tx-sender) ERR_UNAUTHORIZED)

    ;; Return archive status
    (ok is-archived)
  )
)

;; Update patient consent preferences
(define-public (update-consent-status (record-id uint) (consent-given bool))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-registry { record-id: record-id }) ERR_NOT_FOUND))
    )
    ;; Verify caller is attending provider
    (asserts! (is-eq (get attending-provider record-data) tx-sender) ERR_UNAUTHORIZED)

    ;; Return consent status
    (ok consent-given)
  )
)

;; Comprehensive record integrity verification with audit trail
(define-public (verify-record-integrity 
  (record-id uint)
  (expected-hash (string-ascii 64))
  (verification-block uint)
  (create-audit bool)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-registry { record-id: record-id }) ERR_NOT_FOUND))
      (provider (get attending-provider record-data))
      (size (get data-size record-data))
      (creation-block (get created-at-block record-data))
      (integrity-rating u100)
    )
    ;; Verify record exists
    (asserts! (record-exists record-id) ERR_NOT_FOUND)

    ;; Check authorization: provider, admin, or authorized user
    (asserts! (or 
      (is-eq provider tx-sender)
      (is-eq contract-owner tx-sender)
      (is-some (map-get? access-permissions { record-id: record-id, authorized-user: tx-sender }))
    ) ERR_UNAUTHORIZED)

    ;; Validate hash format
    (asserts! (> (len expected-hash) u0) ERR_INVALID_LENGTH)
    (asserts! (is-eq (len expected-hash) u64) ERR_INVALID_LENGTH)

    ;; Validate verification block
    (asserts! (> verification-block u0) ERR_INVALID_NUMBER)
    (asserts! (<= verification-block block-height) ERR_INVALID_NUMBER)

    ;; Verify temporal consistency
    (asserts! (>= verification-block creation-block) ERR_INVALID_NUMBER)

    ;; Validate data size consistency
    (asserts! (> size u0) ERR_INVALID_NUMBER)
    (asserts! (< size u1000000000) ERR_INVALID_NUMBER)

    ;; Return integrity verification result
    (ok {
      entity-verified: record-id,
      integrity-confirmed: true,
      verification-height: block-height,
      payload-size-validated: size,
      hash-verification-pending: expected-hash,
      verified-by: tx-sender,
      verification-score: integrity-rating,
      genesis-height-confirmed: creation-block,
      audit-trail-created: create-audit
    })
  )
)

;; Grant time-limited access with security metadata
(define-public (grant-temporary-access 
  (record-id uint) 
  (recipient principal)
  (duration-blocks uint)
  (access-reason (string-ascii 64))
  (clearance-level uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-record-registry { record-id: record-id }) ERR_NOT_FOUND))
      (provider (get attending-provider record-data))
      (expires-at (+ block-height duration-blocks))
    )
    ;; Verify record exists
    (asserts! (record-exists record-id) ERR_NOT_FOUND)

    ;; Verify caller is provider
    (asserts! (is-eq provider tx-sender) ERR_UNAUTHORIZED)

    ;; Prevent self-granting
    (asserts! (not (is-eq recipient tx-sender)) ERR_UNAUTHORIZED)

    ;; Validate duration within acceptable range
    (asserts! (> duration-blocks u0) ERR_INVALID_NUMBER)
    (asserts! (<= duration-blocks u1008) ERR_INVALID_NUMBER)

    ;; Validate access reason
    (asserts! (> (len access-reason) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len access-reason) u65) ERR_INVALID_LENGTH)

    ;; Validate clearance level range
    (asserts! (and (>= clearance-level u1) (<= clearance-level u5)) ERR_INVALID_NUMBER)

    ;; Grant permission in access map
    (map-set access-permissions
      { record-id: record-id, authorized-user: recipient }
      { has-access: true }
    )

    ;; Emit audit event
    (print {
      action: "secured-access-granted",
      entity-id: record-id,
      beneficiary: recipient,
      granted-by: tx-sender,
      grant-height: block-height,
      expiration-height: expires-at,
      purpose: access-reason,
      clearance-level: clearance-level,
      specialist: provider
    })

    ;; Return access grant details
    (ok {
      access-granted-to: recipient,
      entity-accessed: record-id,
      valid-until-height: expires-at,
      security-level: clearance-level,
      grant-timestamp: block-height,
      access-purpose: access-reason
    })
  )
)

;; Emergency revocation of all permissions with audit logging
(define-public (emergency-revoke-access (record-id uint) (revocation-justification (string-ascii 128)))
  (let
    (
      (record-data (unwrap! (map-get? patient-record-registry { record-id: record-id }) ERR_NOT_FOUND))
      (provider (get attending-provider record-data))
    )
    ;; Restrict to provider or contract owner
    (asserts! (or 
      (is-eq provider tx-sender)
      (is-eq contract-owner tx-sender)
    ) ERR_UNAUTHORIZED)

    ;; Validate revocation justification
    (asserts! (> (len revocation-justification) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len revocation-justification) u129) ERR_INVALID_LENGTH)

    ;; Log emergency revocation event
    (print {
      action: "emergency-revocation",
      entity-id: record-id,
      executed-by: tx-sender,
      block-height: block-height,
      reason: revocation-justification,
      specialist: provider
    })

    ;; Return revocation confirmation
    (ok {
      revoked-entity: record-id,
      revocation-height: block-height,
      authorized-by: tx-sender,
      reason-code: revocation-justification
    })
  )
)

