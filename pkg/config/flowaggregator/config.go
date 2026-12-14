// Copyright 2021 Antrea Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package flowaggregator

type AggregatorTransportProtocol string

const (
	AggregatorTransportProtocolTCP  AggregatorTransportProtocol = "TCP"
	AggregatorTransportProtocolTLS  AggregatorTransportProtocol = "TLS"
	AggregatorTransportProtocolUDP  AggregatorTransportProtocol = "UDP"
	AggregatorTransportProtocolNone AggregatorTransportProtocol = "None"
)

type AggregatorMode string

const (
	// In Aggregate mode, flow records received from source and destination are aggregated and
	// sent as one flow record.
	AggregatorModeAggregate AggregatorMode = "Aggregate"
	// In Proxy mode, flow records are enhanced with some additional information, then sent
	// directly without buffering or aggregation.
	AggregatorModeProxy AggregatorMode = "Proxy"
)

type FlowAggregatorConfig struct {
	// Mode in which to run the flow aggregator. Must be one of "Aggregate" or "Proxy".
	Mode AggregatorMode `yaml:"mode,omitempty"`
	// Provide the active flow record timeout as a duration string. This determines
	// how often the flow aggregator exports the active flow records to the flow
	// collector. Thus, for flows with a continuous stream of packets, a flow record
	// will be exported to the collector once the elapsed time since the last export
	// event in the flow aggregator is equal to the value of this timeout.
	// Note that a record is only exported if a matching flow record has been
	// received from an Antrea Agent since the last export, hence this timeout is
	// only honored as long as it is not smaller than the Agent's
	// activeFlowExportTimeout ("5s" by default), which is the case with the
	// default configuration.
	// Defaults to "60s". Valid time units are "ns", "us" (or "µs"), "ms", "s",
	// "m", "h". Values under 1s are not supported; they will be rounded up to 1s.
	ActiveFlowRecordTimeout string `yaml:"activeFlowRecordTimeout,omitempty"`
	// Provide the inactive flow record timeout as a duration string. This determines
	// how long the flow aggregator retains the aggregated record for a flow after the
	// last matching record was received: once this timeout expires, the aggregated
	// record is deleted, and a subsequent record for the same flow starts a new
	// aggregation. When this timeout is greater than activeFlowRecordTimeout (which is
	// the case by default), the deletion never causes a record to be exported, as any
	// new data has already been exported when the active flow record timeout last
	// expired.
	// Defaults to "90s". Valid time units are "ns", "us" (or "µs"), "ms", "s",
	// "m", "h". Values under 1s are not supported; they will be rounded up to 1s.
	InactiveFlowRecordTimeout string `yaml:"inactiveFlowRecordTimeout,omitempty"`
	// Transport protocol over which the aggregator collects IPFIX records from all Agents.
	// Defaults to "tls"
	AggregatorTransportProtocol AggregatorTransportProtocol `yaml:"aggregatorTransportProtocol,omitempty"`
	// Provide an extra DNS name or IP address of flow aggregator for generating TLS certificate.
	FlowAggregatorAddress string `yaml:"flowAggregatorAddress,omitempty"`
	// RecordContents enables configuring some fields in the flow records. Fields can be
	// excluded to reduce record size.
	RecordContents RecordContentsConfig `yaml:"recordContents,omitempty"`
	// APIServer contains APIServer related configuration options.
	APIServer APIServerConfig `yaml:"apiServer,omitempty"`
	// FlowCollector contains external IPFIX or JSON collector related configuration options.
	FlowCollector FlowCollectorConfig `yaml:"flowCollector,omitempty"`
	// ClickHouse contains ClickHouse related configuration options.
	ClickHouse ClickHouseConfig `yaml:"clickHouse,omitempty"`
	// S3Uploader contains configuration options for uploading flow records to AWS S3.
	S3Uploader S3UploaderConfig `yaml:"s3Uploader,omitempty"`
	// FlowLogger contains configuration options for writing flow records to a local log file.
	FlowLogger FlowLoggerConfig `yaml:"flowLogger,omitempty"`
	// FlowStreamService contains configuration options for the FlowStreamService gRPC server,
	// which streams flow records to consumers such as antrea-ui.
	FlowStreamService FlowStreamServiceConfig `yaml:"flowStreamService,omitempty"`
	// RecordBufferSize is the number of entries in the ring buffer used to distribute
	// flow records to exporters. Each exporter independently consumes from the buffer.
	// Defaults to 8192.
	RecordBufferSize int32 `yaml:"recordBufferSize,omitempty"`
	// Provide a ClusterID to be added to records. By default this ID is an autogenerated UUID
	// which can be found in the antrea-cluster-identity ConfigMap
	ClusterID string `yaml:"clusterID,omitempty"`
}

type RecordContentsConfig struct {
	PodLabels bool `yaml:"podLabels,omitempty"`
}

type APIServerConfig struct {
	// APIPort is the port for the antrea-agent APIServer to serve on.
	// Defaults to 10348.
	APIPort int `yaml:"apiPort,omitempty"`
	// Cipher suites to use.
	TLSCipherSuites string `yaml:"tlsCipherSuites,omitempty"`
	// TLS min version.
	TLSMinVersion string `yaml:"tlsMinVersion,omitempty"`
}

type FlowCollectorConfig struct {
	// Enable is the switch to enable exporting flow records to external flow collector.
	Enable bool `yaml:"enable,omitempty"`
	// Provide the flow collector address as string with format <IP>:<port>[:<proto>], where proto is tcp or udp.
	// If no L4 transport proto is given, we consider tcp as default.
	// Defaults to "".
	Address string `yaml:"address,omitempty"`
	// Provide the 32-bit Observation Domain ID which will uniquely identify this instance of the flow
	// aggregator to an external flow collector. If omitted, an Observation Domain ID will be generated
	// from the persistent cluster UUID generated by Antrea. Failing that (e.g. because the cluster UUID
	// is not available), a value will be randomly generated, which may vary across restarts of the flow
	// aggregator.
	ObservationDomainID *uint32 `yaml:"observationDomainID,omitempty"`
	// Provide format for records sent to the configured flow collector. Supported formats are IPFIX and JSON.
	// Defaults to "IPFIX"
	RecordFormat string `yaml:"recordFormat,omitempty"`
	// Template retransmission interval when using the udp protocol to export records.
	// The value must be provided as a duration string. Defaults to 600s.
	// Valid time units are "ns", "us" (or "µs"), "ms", "s", "m", "h".
	TemplateRefreshTimeout string `yaml:"templateRefreshTimeout,omitempty"`
	// Maximum message size to use for IPFIX records. If set to 0 (recommended), a reasonable
	// default value will be used based on the protocol (tcp or udp) used to connect to the collector.
	// Min valid value is 512 and max valid value is 65535.
	MaxIPFIXMsgSize int32 `yaml:"maxIPFIXMsgSize,omitempty"`
	// TLS / mTLS configuration when exporting to the flowCollector.
	// This is only available when using TCP as the protocol.
	TLS FlowCollectorTLSConfig `yaml:"tls,omitempty"`
	// Include the names of K8s objects (Pods, Nodes, ...) as information elements in exported records.
	// Defaults to true.
	IncludeK8sNames *bool `yaml:"includeK8sNames,omitempty"`
	// Include the UIDs of K8s objects (Pods, Nodes, ...) as information elements in exported records.
	// Defaults to false.
	IncludeK8sUIDs *bool `yaml:"includeK8sUIDs,omitempty"`
}

type FlowCollectorTLSConfig struct {
	// Enable TLS.
	Enable bool `yaml:"enable,omitempty"`
	// Name of the Secret containing the CA certificate used to authenticate the
	// flowCollector. Default root CAs will be used if this field is empty. The Secret must be
	// created in the Namespace in which the Flow Aggregator is deployed, and it must contain
	// the ca.crt key.
	CASecretName string `yaml:"caSecretName,omitempty"`
	// ServerName is used to verify the hostname on the returned certificates. It is also
	// included in the client's handshake (SNI) to support virtual hosting unless it is an IP
	// address. If this field is omitted, the hostname used for certificate verification will
	// default to the provided server address (flowCollector's address).
	ServerName string `yaml:"serverName,omitempty"`
	// Name of the Secret containing the client's certificate and private key for mTLS. If
	// omitted, client authentication will be disabled. The Secret must be created in Namespace
	// in which the Flow Aggregator is deployed, and it must be of type kubernetes.io/tls and
	// contain the tls.crt and tls.key keys.
	ClientSecretName string `yaml:"clientSecretName,omitempty"`
	// TLS min version.
	MinVersion string `yaml:"minVersion,omitempty"`
}

type ClickHouseConfig struct {
	// Enable is the switch to enable exporting flow records to ClickHouse.
	Enable bool `yaml:"enable,omitempty"`
	// Database is the name of database where Antrea "flows" table is created.
	Database string `yaml:"database,omitempty"`
	// DatabaseURL is the url to the database. Provide the database URL as a string with format
	// <Protocol>://<ClickHouse server FQDN or IP>:<ClickHouse port>. The protocol has to be one
	// from below: "tcp", "tls", "http", "https". When "tls" or "https" is used, tls will be enabled.
	// Defaults to "tcp://clickhouse-clickhouse.flow-visibility.svc:9000"
	DatabaseURL string `yaml:"databaseURL,omitempty"`
	// Debug enables debug logs from ClickHouse sql driver. Defaults to false.
	Debug bool `yaml:"debug,omitempty"`
	// Compress enables lz4 compression when committing flow records. Defaults to true.
	Compress *bool `yaml:"compress,omitempty"`
	// CommitInterval is the periodical interval between batch commit of flow records to DB.
	// Defaults to "8s". Valid time units are "ns", "us" (or "µs"), "ms", "s", "m", "h".
	// Min value allowed is "1s".
	CommitInterval string `yaml:"commitInterval,omitempty"`
	// TLS configuration options, when using TLS to connect to the ClickHouse service.
	TLS ClickHouseTLSConfig `yaml:"tls,omitempty"`
}

type ClickHouseTLSConfig struct {
	// InsecureSkipVerify determines whether to skip the verification of the server's certificate chain and host name.
	// Default is false.
	InsecureSkipVerify bool `yaml:"insecureSkipVerify,omitempty"`
	// CACert determines whether to use custom CA certificate. Default root CAs will be used if false.
	// If true, a Secret named "flow-aggregator-ca" must be provided with the following keys:
	// ca.crt: <CA certificate>
	CACert bool `yaml:"caCert,omitempty"`
}

type S3UploaderConfig struct {
	// Enable is the switch to enable exporting flow records to AWS S3.
	// At the moment, the flow aggregator will look for the "standard" environment variables to
	// authenticate to AWS. These can be static credentials (AWS_ACCESS_KEY_ID,
	// AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN) or a Web Identity Token
	// (AWS_WEB_IDENTITY_TOKEN_FILE).
	Enable bool `yaml:"enable,omitempty"`
	// BucketName is the name of the S3 bucket to which flow records will be uploaded. If this
	// field is empty, initialization will fail.
	BucketName string `yaml:"bucketName"`
	// BucketPrefix is the prefix ("folder") under which flow records will be uploaded. If this
	// is omitted, flow records will be uploaded to the root of the bucket.
	BucketPrefix string `yaml:"bucketPrefix,omitempty"`
	// Region is used as a "hint" to get the region in which the provided bucket is located.
	// An error will occur if the bucket does not exist in the AWS partition the region hint
	// belongs to. If region is omitted, the value of the AWS_REGION environment variable will
	// be used, and if it is missing, we will default to "us-west-2".
	Region string `yaml:"region,omitempty"`
	// RecordFormat defines the format of the flow records uploaded to S3. Only "CSV" is
	// supported at the moment.
	RecordFormat string `yaml:"recordFormat,omitempty"`
	// Compress enables gzip compression when uploading files to S3. Defaults to true.
	Compress *bool `yaml:"compress,omitempty"`
	// MaxRecordsPerFile is the maximum number of records per file uploaded. It is not recommended
	// to change this value. Defaults to 1,000,000.
	MaxRecordsPerFile int32 `yaml:"maxRecordsPerFile,omitempty"`
	// UploadInterval is the duration between each file upload to S3.
	UploadInterval string `yaml:"uploadInterval,omitempty"`
}

type FlowLoggerConfig struct {
	// Enable is the switch to enable writing flow records to a local log file.
	Enable bool `yaml:"enable,omitempty"`
	// Path is the path to the local log file. Defaults to the antrea-flows.log file in the
	// operating system's default directory for temporary files (provided by os.TempDir).
	Path string `yaml:"path,omitempty"`
	// MaxSize is the maximum size in MB of a log file before it gets rotated. Defaults to 100MB.
	MaxSize int32 `yaml:"maxSize,omitempty"`
	// MaxBackups is the maximum number of old log files to retain. If set to 0, all log files
	// will be retained (unless MaxAge causes them to be deleted). Defaults to 3.
	MaxBackups int32 `yaml:"maxBackups,omitempty"`
	// MaxAge is the maximum number of days to retain old log files based on the timestamp
	// encoded in their filename. The default (0) is not to remove old log files based on age.
	MaxAge int32 `yaml:"maxAge,omitempty"`
	// Compress enables gzip compression on rotated files. Defaults to true.
	Compress *bool `yaml:"compress,omitempty"`
	// RecordFormat defines the format of the flow records logged to file. Only "CSV" is
	// supported at the moment.
	RecordFormat string `yaml:"recordFormat,omitempty"`
	// Filters can be used to select which flow records to log to file. The provided filters are
	// OR-ed to determine whether a specific flow should be logged. By default, all flows are
	// logged.
	Filters []FlowFilter `yaml:"filters,omitempty"`
	// PrettyPrint enables conversion of some numeric fields to a more meaningful string
	// representation.
	PrettyPrint *bool `yaml:"prettyPrint,omitempty"`
}

// FlowStreamServiceConfig configures the FlowStreamService gRPC server. Every field is read once,
// when the Flow Aggregator starts: unlike the exporter settings, a change to any of them does not take
// effect on an in-place edit of the ConfigMap and requires the Flow Aggregator to be restarted. Helm's
// config checksum annotation takes care of that on chart upgrade.
type FlowStreamServiceConfig struct {
	// Enable is the switch to enable the FlowStreamService gRPC server (port 14740). The
	// server streams flow records to consumers such as antrea-ui. It uses server-side TLS
	// (the same self-signed certificate as the gRPC collector). Clients must additionally
	// present valid Kubernetes credentials: either a bearer token as
	// "authorization: Bearer <token>" gRPC metadata, validated via the TokenReview API, or
	// an X.509 client certificate as the TLS client credential of the connection, verified
	// against the cluster's client CA bundle.
	// Which records a client then receives is decided by Kubernetes RBAC on the virtual
	// "flows.observability.antrea.io" resource: a client must be granted "list"
	// (or "watch", to follow) in every Namespace it asks about, and holds "get" on
	// "flows/identity" in a Namespace to identify that Namespace's endpoints
	// inside other records it receives. See the antrea-flow-viewer ClusterRole.
	// The FlowStreamService is not supported in Proxy mode. Defaults to true in Aggregate
	// mode, and to false in Proxy mode.
	Enable *bool `yaml:"enable,omitempty"`
	// MaxStreamsPerClientIP is the maximum number of concurrent flow streams the server
	// accepts from one client IP address. A stream refused by this limit is rejected with the
	// retryable gRPC ResourceExhausted code. The limit keys on the source IP of the
	// connection, not on the authenticated user, so a client which opens one stream per user
	// (as antrea-ui does) is a single key and this is in effect the number of users it can
	// serve at once. Defaults to 64. Must be greater than 0 and strictly smaller than
	// MaxTotalStreams.
	MaxStreamsPerClientIP int32 `yaml:"maxStreamsPerClientIP,omitempty"`
	// MaxTotalStreams is the maximum number of concurrent flow streams the server accepts
	// across all clients, and the number of concurrent streams it advertises as the limit for
	// a single connection. A stream refused by this limit is rejected with the retryable gRPC
	// ResourceExhausted code. Defaults to 256. Must be greater than
	// MaxStreamsPerClientIP, so that a client reaching its own limit is answered rather than
	// having its call parked by its own gRPC transport.
	MaxTotalStreams int32 `yaml:"maxTotalStreams,omitempty"`
}

type NetworkPolicyRuleAction string

const (
	NetworkPolicyRuleActionNone   NetworkPolicyRuleAction = "None"
	NetworkPolicyRuleActionAllow  NetworkPolicyRuleAction = "Allow"
	NetworkPolicyRuleActionDrop   NetworkPolicyRuleAction = "Drop"
	NetworkPolicyRuleActionReject NetworkPolicyRuleAction = "Reject"
)

// FlowFilter will match a flow if all individual conditions are fulfilled.
type FlowFilter struct {
	// IngressNetworkPolicyRuleActions supports filtering based on the action name for the
	// ingress policy rule applied to the flow. By default, all actions are considered.
	IngressNetworkPolicyRuleActions []NetworkPolicyRuleAction `yaml:"ingressNetworkPolicyRuleActions,omitempty"`
	// EgressNetworkPolicyRuleActions supports filtering based on the action name for the egress
	// policy rule applied to the flow. By default, all actions are considered.
	EgressNetworkPolicyRuleActions []NetworkPolicyRuleAction `yaml:"egressNetworkPolicyRuleActions,omitempty"`
}
