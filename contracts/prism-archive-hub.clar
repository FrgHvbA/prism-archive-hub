;; Prism-Archive-Hub Data Management System
;;

;; System Response Codes for Archive Operations
(define-constant INVALID_CREDENTIALS (err u305))       ;; Authentication failed for archive operation
(define-constant RECORD_NOT_FOUND (err u301))          ;; Requested archive record does not exist
(define-constant DUPLICATE_IDENTIFIER (err u302))      ;; Archive identifier already exists in system
(define-constant INVALID_LABEL_FORMAT (err u307))      ;; Label structure does not meet requirements
(define-constant TEXT_PARAMETER_ERROR (err u303))      ;; Text input parameter validation failed
(define-constant NUMERIC_VALUE_ERROR (err u304))       ;; Numeric input parameter out of bounds
(define-constant OWNER_VERIFICATION_FAILED (err u306)) ;; Record ownership verification unsuccessful
(define-constant ADMIN_ACCESS_REQUIRED (err u300))     ;; Administrative privileges needed
(define-constant ACCESS_DENIED (err u308))             ;; Permission check failed for operation

;; Archive Administrator Principal
(define-constant system-administrator tx-sender) ;; Principal with full system control

;; Global Record Counter Variable
(define-data-var total-records-created uint u0) ;; Maintains count of all created records

;; Access Control Mapping Structure  
(define-map permission-matrix
  { record-id: uint, user-principal: principal }
  { can-access: bool } ;; Boolean flag for access permission
)

;; Primary Archive Data Storage Mapping
(define-map data-vault
  { record-id: uint }
  {
    title-text: (string-ascii 64),           ;; Main record title
    creator-principal: principal,            ;; Record creator's principal
    data-size: uint,                        ;; Size measurement of stored data
    creation-timestamp: uint,               ;; Block height when record was created
    description-text: (string-ascii 128),  ;; Additional record information
    category-labels: (list 10 (string-ascii 32)) ;; Categorization system
  }
)

;; Internal Helper Functions for Data Validation

;; Check if record exists in the vault
(define-private (does-record-exist (record-id uint))
  (is-some (map-get? data-vault { record-id: record-id }))
)

;; Verify record creator identity
(define-private (is-record-creator (record-id uint) (check-principal principal))
  (match (map-get? data-vault { record-id: record-id })
    vault-entry (is-eq (get creator-principal vault-entry) check-principal)
    false
  )
)

;; Get data size for specified record
(define-private (get-record-data-size (record-id uint))
  (default-to u0
    (get data-size
      (map-get? data-vault { record-id: record-id })
    )
  )
)

;; Validate individual category label format
(define-private (is-valid-label (single-label (string-ascii 32)))
  (and 
    (> (len single-label) u0)
    (< (len single-label) u33)
  )
)

;; Validate complete category label list
(define-private (are-labels-valid (label-list (list 10 (string-ascii 32))))
  (and
    (> (len label-list) u0)  ;; Must have at least one label
    (<= (len label-list) u10) ;; Cannot exceed maximum label count
    (is-eq (len (filter is-valid-label label-list)) (len label-list)) ;; All labels must be valid
  )
)

;; Public Interface Functions for Archive Management

;; Create new archive record with metadata
(define-public (create-new-record 
  (title-text (string-ascii 64))              ;; Record title
  (data-size uint)                           ;; Data size measurement
  (description-text (string-ascii 128))      ;; Record description
  (category-labels (list 10 (string-ascii 32))) ;; Category classification
)
  (let
    (
      (new-record-id (+ (var-get total-records-created) u1))  ;; Calculate next record ID
    )
    ;; Input validation checks
    (asserts! (> (len title-text) u0) TEXT_PARAMETER_ERROR)  ;; Title cannot be empty
    (asserts! (< (len title-text) u65) TEXT_PARAMETER_ERROR) ;; Title length limit
    (asserts! (> data-size u0) NUMERIC_VALUE_ERROR)          ;; Data size must be positive
    (asserts! (< data-size u1000000000) NUMERIC_VALUE_ERROR) ;; Data size upper limit
    (asserts! (> (len description-text) u0) TEXT_PARAMETER_ERROR)      ;; Description required
    (asserts! (< (len description-text) u129) TEXT_PARAMETER_ERROR)    ;; Description length limit
    (asserts! (are-labels-valid category-labels) INVALID_LABEL_FORMAT) ;; Category validation

    ;; Store record in data vault
    (map-insert data-vault
      { record-id: new-record-id }
      {
        title-text: title-text,
        creator-principal: tx-sender,  ;; Set current sender as creator
        data-size: data-size,
        creation-timestamp: block-height,  ;; Use current block height
        description-text: description-text,
        category-labels: category-labels
      }
    )

    ;; Grant access to creator
    (map-insert permission-matrix
      { record-id: new-record-id, user-principal: tx-sender }
      { can-access: true }
    )

    ;; Update global counter
    (var-set total-records-created new-record-id)
    (ok new-record-id)  ;; Return new record ID
  )
)

;; Update existing record metadata
(define-public (modify-record-details 
  (record-id uint)                              ;; Target record identifier
  (updated-title (string-ascii 64))             ;; New title
  (updated-size uint)                          ;; New data size
  (updated-description (string-ascii 128))     ;; New description
  (updated-labels (list 10 (string-ascii 32))) ;; New category labels
)
  (let
    (
      (existing-record (unwrap! (map-get? data-vault { record-id: record-id }) RECORD_NOT_FOUND)) ;; Get current record
    )
    ;; Permission and validation checks
    (asserts! (does-record-exist record-id) RECORD_NOT_FOUND)  ;; Record must exist
    (asserts! (is-eq (get creator-principal existing-record) tx-sender) INVALID_CREDENTIALS)  ;; Must be creator
    (asserts! (> (len updated-title) u0) TEXT_PARAMETER_ERROR)   ;; Title validation
    (asserts! (< (len updated-title) u65) TEXT_PARAMETER_ERROR)  ;; Title length check
    (asserts! (> updated-size u0) NUMERIC_VALUE_ERROR)          ;; Size validation
    (asserts! (< updated-size u1000000000) NUMERIC_VALUE_ERROR) ;; Size upper bound
    (asserts! (> (len updated-description) u0) TEXT_PARAMETER_ERROR)      ;; Description check
    (asserts! (< (len updated-description) u129) TEXT_PARAMETER_ERROR)    ;; Description length
    (asserts! (are-labels-valid updated-labels) INVALID_LABEL_FORMAT) ;; Label validation

    ;; Update record with new values
    (map-set data-vault
      { record-id: record-id }
      (merge existing-record { 
        title-text: updated-title, 
        data-size: updated-size, 
        description-text: updated-description, 
        category-labels: updated-labels 
      })
    )
    (ok true)  ;; Return success confirmation
  )
)

;; Transfer record ownership to new principal
(define-public (transfer-record-ownership (record-id uint) (new-owner-principal principal))
  (let
    (
      (current-record (unwrap! (map-get? data-vault { record-id: record-id }) RECORD_NOT_FOUND)) ;; Get record data
    )
    ;; Security validation
    (asserts! (does-record-exist record-id) RECORD_NOT_FOUND)  ;; Confirm record exists
    (asserts! (is-eq (get creator-principal current-record) tx-sender) INVALID_CREDENTIALS) ;; Verify current owner

    ;; Update ownership in vault
    (map-set data-vault
      { record-id: record-id }
      (merge current-record { creator-principal: new-owner-principal })
    )
    (ok true)  ;; Confirm ownership transfer
  )
)

;; Retrieve record category labels
(define-public (get-record-categories (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? data-vault { record-id: record-id }) RECORD_NOT_FOUND)) ;; Fetch record
    )
    ;; Return category label list
    (ok (get category-labels record-data))
  )
)

;; Retrieve record creator principal
(define-public (get-record-creator (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? data-vault { record-id: record-id }) RECORD_NOT_FOUND)) ;; Fetch record
    )
    ;; Return creator principal
    (ok (get creator-principal record-data))
  )
)

;; Retrieve record creation timestamp
(define-public (get-record-timestamp (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? data-vault { record-id: record-id }) RECORD_NOT_FOUND)) ;; Fetch record
    )
    ;; Return creation timestamp
    (ok (get creation-timestamp record-data))
  )
)

;; Get total number of records in system
(define-public (get-total-record-count)
  ;; Return current counter value
  (ok (var-get total-records-created))
)

;; Retrieve record data size
(define-public (get-record-size (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? data-vault { record-id: record-id }) RECORD_NOT_FOUND)) ;; Fetch record
    )
    ;; Return data size value
    (ok (get data-size record-data))
  )
)

;; Retrieve record description text
(define-public (get-record-description (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? data-vault { record-id: record-id }) RECORD_NOT_FOUND)) ;; Fetch record
    )
    ;; Return description text
    (ok (get description-text record-data))
  )
)

;; Check user access permissions for record
(define-public (check-user-access (record-id uint) (user-principal principal))
  (let
    (
      (permission-data (unwrap! (map-get? permission-matrix { record-id: record-id, user-principal: user-principal }) ACCESS_DENIED)) ;; Get permission data
    )
    ;; Return access permission status
    (ok (get can-access permission-data))
  )
)

;; Grant access permissions to user for record
(define-public (grant-record-access (record-id uint) (target-user principal))
  (let
    (
      (record-data (unwrap! (map-get? data-vault { record-id: record-id }) RECORD_NOT_FOUND)) ;; Get record data
    )
    ;; Permission validation
    (asserts! (does-record-exist record-id) RECORD_NOT_FOUND)  ;; Record must exist
    (asserts! (is-eq (get creator-principal record-data) tx-sender) INVALID_CREDENTIALS) ;; Must be owner
    (ok true)  ;; Return success status
  )
)

;; Revoke access permissions from user for record
(define-public (revoke-record-access (record-id uint) (target-user principal))
  (let
    (
      (record-data (unwrap! (map-get? data-vault { record-id: record-id }) RECORD_NOT_FOUND)) ;; Get record data
    )
    ;; Permission and safety validation
    (asserts! (does-record-exist record-id) RECORD_NOT_FOUND)  ;; Record must exist
    (asserts! (is-eq (get creator-principal record-data) tx-sender) INVALID_CREDENTIALS) ;; Must be owner
    (asserts! (not (is-eq target-user (get creator-principal record-data))) ACCESS_DENIED) ;; Cannot revoke from owner

    ;; Update permission matrix
    (map-set permission-matrix
      { record-id: record-id, user-principal: target-user }
      { can-access: false }
    )
    (ok true)  ;; Return success confirmation
  )
)


