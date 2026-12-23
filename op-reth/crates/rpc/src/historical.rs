//! Client support for optimism historical RPC requests.

use crate::sequencer::Error;
use alloy_eips::{BlockId, BlockNumberOrTag};
use alloy_json_rpc::{RequestPacket, ResponsePacket, RpcRecv, RpcSend};
use alloy_primitives::{B256, BlockNumber, U64};
use alloy_rpc_client::RpcClient;
use alloy_rpc_types_eth::Filter;
use alloy_transport::{TransportError, TransportErrorKind, TransportFut, TransportResult};
use jsonrpsee::BatchResponseBuilder;
use jsonrpsee_core::{
    middleware::{Batch, BatchEntry, Notification, RpcServiceT},
    server::MethodResponse,
};
use jsonrpsee_types::{ErrorObjectOwned, Params, Request};
use parking_lot::Mutex;
use reth_storage_api::{BlockReaderIdExt, TransactionsProvider};
use schnellru::{ByLength, LruMap};
use serde_json::value::RawValue;
use std::{
    future::Future,
    sync::Arc,
    task,
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;
use tracing::{debug, warn};

/// [MANTLE] Maximum number of filters installed on the historical endpoint that are tracked.
/// When full, the least recently used filter is forgotten; polling it then fails locally as an
/// unknown filter, and the client has to install it again.
const MAX_HISTORICAL_FILTERS: u32 = 10_000;

/// [MANTLE] Maximum number of transaction hashes remembered as missing from the historical
/// endpoint.
const MAX_MISSING_TRANSACTIONS: u32 = 16_384;

/// [MANTLE] How long a transaction hash reported missing by the historical endpoint is looked up
/// locally only. History before the cutoff does not change, so a miss stays valid; the limit
/// only bounds how long a history backend that is still filling in would be skipped.
const MISSING_TRANSACTION_TTL: Duration = Duration::from_secs(60);

/// [MANTLE] Time allowed to connect to the historical endpoint.
const HISTORICAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// [MANTLE] Time allowed for one request to the historical endpoint, reading the body included.
const HISTORICAL_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// [MANTLE] Requests forwarded to the historical endpoint at once. A forwarded answer is held in
/// memory whole, so this times the response limit bounds what forwarding can occupy; further
/// requests wait for a slot. Transaction and receipt lookups by hash take no slot, see
/// [`takes_forwarding_slot`].
const MAX_CONCURRENT_HISTORICAL_REQUESTS: usize = 8;

/// [MANTLE] Whether a forwarded request waits for one of the
/// [`MAX_CONCURRENT_HISTORICAL_REQUESTS`] slots.
///
/// A transaction is polled by hash until it lands. The node does not have it yet, so the first
/// poll is forwarded, and again once [`MISSING_TRANSACTION_TTL`] has passed. Queued behind slow
/// range queries, a receipt poll right after sending would wait for them. Both answers are a
/// single transaction; flooding them is the gateway's to limit.
fn takes_forwarding_slot(method: &str) -> bool {
    !matches!(method, "eth_getTransactionByHash" | "eth_getTransactionReceipt")
}

/// [MANTLE] The node's own RPC limits, applied to forwarded answers. Forwarding runs in RPC
/// middleware, ahead of the handlers that enforce these limits for local answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoricalRpcLimits {
    /// Largest answer read from the historical endpoint and returned to the caller, in bytes
    /// (`--rpc.max-response-size`).
    pub max_response_bytes: usize,
    /// Most logs a multi-block log query may return (`--rpc.max-logs-per-response`), `None` for
    /// no limit.
    pub max_logs_per_response: Option<usize>,
}

impl Default for HistoricalRpcLimits {
    /// reth's defaults for `--rpc.max-response-size` (160 MB) and
    /// `--rpc.max-logs-per-response` (20,000).
    fn default() -> Self {
        Self { max_response_bytes: 160 * 1024 * 1024, max_logs_per_response: Some(20_000) }
    }
}

/// [MANTLE] A historical answer larger than [`HistoricalRpcLimits::max_response_bytes`]; reading
/// stopped at the limit.
#[derive(Debug, thiserror::Error)]
#[error("historical response exceeds {limit} bytes")]
struct ResponseTooLarge {
    limit: usize,
}

/// [MANTLE] HTTP transport to the historical endpoint with timeouts and a cap on how much of an
/// answer is read, so neither a slow endpoint nor a large answer can tie up the node.
#[derive(Debug, Clone)]
struct BoundedHttp {
    client: reqwest::Client,
    url: reqwest::Url,
    max_response_bytes: usize,
}

impl BoundedHttp {
    fn new(
        url: reqwest::Url,
        max_response_bytes: usize,
        request_timeout: Duration,
    ) -> Result<Self, Error> {
        let client = reqwest::Client::builder()
            .connect_timeout(HISTORICAL_CONNECT_TIMEOUT)
            .timeout(request_timeout)
            .build()
            .map_err(|err| Error::InvalidUrl(err.to_string()))?;
        Ok(Self { client, url, max_response_bytes })
    }

    async fn send(self, req: RequestPacket) -> TransportResult<ResponsePacket> {
        let body = serde_json::to_vec(&req).map_err(TransportError::ser_err)?;
        let mut resp = self
            .client
            .post(self.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(TransportErrorKind::custom)?;
        let status = resp.status();
        let too_large =
            || TransportErrorKind::custom(ResponseTooLarge { limit: self.max_response_bytes });
        if resp.content_length().is_some_and(|len| len > self.max_response_bytes as u64) {
            return Err(too_large());
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(TransportErrorKind::custom)? {
            if body.len() + chunk.len() > self.max_response_bytes {
                return Err(too_large());
            }
            body.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            // As alloy's HTTP transport: a JSON-RPC error carried by a non-2xx answer is still
            // that error, anything else is an HTTP error.
            if let Ok(response) = serde_json::from_slice::<ResponsePacket>(&body) &&
                response.is_error()
            {
                return Ok(response);
            }
            return Err(TransportErrorKind::http_error(
                status.as_u16(),
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        serde_json::from_slice(&body)
            .map_err(|err| TransportError::deser_err(err, String::from_utf8_lossy(&body)))
    }
}

impl tower::Service<RequestPacket> for BoundedHttp {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, _cx: &mut task::Context<'_>) -> task::Poll<Result<(), Self::Error>> {
        task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: RequestPacket) -> Self::Future {
        Box::pin(self.clone().send(req))
    }
}

/// [MANTLE] Returns the limit an answer exceeded, if the error is [`ResponseTooLarge`].
fn response_too_large(err: &Error) -> Option<usize> {
    let Error::TransportError(alloy_json_rpc::RpcError::Transport(TransportErrorKind::Custom(err))) =
        err
    else {
        return None;
    };
    err.downcast_ref::<ResponseTooLarge>().map(|err| err.limit)
}

/// A client that can be used to forward RPC requests for historical data to an endpoint.
///
/// This is intended to be used for OP-Mainnet pre-bedrock data, allowing users to query historical
/// state.
#[derive(Debug, Clone)]
pub struct HistoricalRpcClient {
    inner: Arc<HistoricalRpcClientInner>,
}

impl HistoricalRpcClient {
    /// Constructs a new historical RPC client with the given endpoint URL.
    ///
    /// [MANTLE] Requests time out, and answers are read only up to
    /// [`HistoricalRpcLimits::max_response_bytes`]; see [`BoundedHttp`].
    pub fn new(endpoint: &str, limits: HistoricalRpcLimits) -> Result<Self, Error> {
        Self::with_request_timeout(endpoint, limits, HISTORICAL_REQUEST_TIMEOUT)
    }

    fn with_request_timeout(
        endpoint: &str,
        limits: HistoricalRpcLimits,
        request_timeout: Duration,
    ) -> Result<Self, Error> {
        let url =
            endpoint.parse::<reqwest::Url>().map_err(|err| Error::InvalidUrl(err.to_string()))?;
        let is_local = alloy_transport::utils::guess_local_url(url.as_str());
        let transport = BoundedHttp::new(url, limits.max_response_bytes, request_timeout)?;
        let client = RpcClient::new(transport, is_local);

        Ok(Self {
            inner: Arc::new(HistoricalRpcClientInner {
                historical_endpoint: endpoint.to_string(),
                client,
                limits,
            }),
        })
    }

    /// Constructs a historical RPC client around an existing [`RpcClient`], for tests.
    #[cfg(test)]
    fn with_client(client: RpcClient, limits: HistoricalRpcLimits) -> Self {
        Self {
            inner: Arc::new(HistoricalRpcClientInner {
                historical_endpoint: "http://localhost:0".to_string(),
                client,
                limits,
            }),
        }
    }

    /// Returns a reference to the underlying RPC client
    fn client(&self) -> &RpcClient {
        &self.inner.client
    }

    /// [MANTLE] The node's RPC limits applied to forwarded answers.
    fn limits(&self) -> HistoricalRpcLimits {
        self.inner.limits
    }

    /// Forwards a JSON-RPC request to the historical endpoint.
    ///
    /// Errors are returned to the caller unlogged: expected errors (e.g. the method-not-found
    /// probe answered by l2geth) must not produce log noise, so callers log at the level
    /// appropriate to how they handle the failure.
    pub async fn request<Params: RpcSend, Resp: RpcRecv>(
        &self,
        method: &str,
        params: Params,
    ) -> Result<Resp, Error> {
        let resp = self.client().request::<Params, Resp>(method.to_string(), params).await?;

        Ok(resp)
    }

    /// Returns the configured historical endpoint URL
    pub fn endpoint(&self) -> &str {
        &self.inner.historical_endpoint
    }
}

#[derive(Debug)]
struct HistoricalRpcClientInner {
    historical_endpoint: String,
    client: RpcClient,
    limits: HistoricalRpcLimits,
}

/// A layer that provides historical RPC forwarding functionality for a given service.
#[derive(Debug, Clone)]
pub struct HistoricalRpc<P> {
    inner: Arc<HistoricalRpcInner<P>>,
}

impl<P> HistoricalRpc<P> {
    /// Constructs a new historical RPC layer with the given provider, client and bedrock block
    /// number.
    pub fn new(provider: P, client: HistoricalRpcClient, bedrock_block: BlockNumber) -> Self {
        let inner = Arc::new(HistoricalRpcInner::new(provider, client, bedrock_block));

        Self { inner }
    }
}

impl<S, P> tower::Layer<S> for HistoricalRpc<P> {
    type Service = HistoricalRpcService<S, P>;

    fn layer(&self, inner: S) -> Self::Service {
        HistoricalRpcService::new(inner, self.inner.clone())
    }
}

/// A service that intercepts RPC calls and forwards pre-bedrock historical requests
/// to a dedicated endpoint.
///
/// This checks if the request is for a pre-bedrock block and forwards it via the configured
/// historical RPC client.
#[derive(Debug, Clone)]
pub struct HistoricalRpcService<S, P> {
    /// The inner service that handles regular RPC requests
    inner: S,
    /// The context required to forward historical requests.
    historical: Arc<HistoricalRpcInner<P>>,
}

impl<S, P> HistoricalRpcService<S, P> {
    /// Constructs a new historical RPC service with the given inner service, historical client,
    /// provider, and bedrock block number.
    const fn new(inner: S, historical: Arc<HistoricalRpcInner<P>>) -> Self {
        Self { inner, historical }
    }
}

impl<S, P> RpcServiceT for HistoricalRpcService<S, P>
where
    S: RpcServiceT<
            MethodResponse = MethodResponse,
            BatchResponse = MethodResponse,
            NotificationResponse = MethodResponse,
        > + Send
        + Sync
        + Clone
        + 'static,
    P: BlockReaderIdExt + TransactionsProvider + Send + Sync + Clone + 'static,
{
    type MethodResponse = S::MethodResponse;
    type NotificationResponse = S::NotificationResponse;
    type BatchResponse = S::BatchResponse;

    fn call<'a>(&self, req: Request<'a>) -> impl Future<Output = Self::MethodResponse> + Send + 'a {
        let inner_service = self.inner.clone();
        let historical = self.historical.clone();

        Box::pin(async move {
            // Check if request should be forwarded to historical endpoint
            if let Some(response) = historical.maybe_forward_request(&req).await {
                return response;
            }

            // Handle the request with the inner service
            inner_service.call(req).await
        })
    }

    fn batch<'a>(
        &self,
        mut req: Batch<'a>,
    ) -> impl Future<Output = Self::BatchResponse> + Send + 'a {
        let this = self.clone();
        let historical = self.historical.clone();

        async move {
            let mut needs_forwarding = false;
            for entry in req.iter_mut() {
                if let Ok(BatchEntry::Call(call)) = entry &&
                    historical.should_forward_request(call)
                {
                    needs_forwarding = true;
                    break;
                }
            }

            if !needs_forwarding {
                // no call needs to be forwarded and we can simply perform this batch request
                return this.inner.batch(req).await;
            }

            // [MANTLE] Bounded like a local batch. Each call's answer is bounded on its own, but
            // they accumulate here after the call has released its forwarding slot.
            let mut batch_rp =
                BatchResponseBuilder::new_with_limit(historical.client.limits().max_response_bytes);
            let mut got_notification = false;

            for batch_entry in req {
                match batch_entry {
                    Ok(BatchEntry::Call(req)) => {
                        let rp = this.call(req).await;
                        if let Err(err) = batch_rp.append(rp) {
                            return err;
                        }
                    }
                    Ok(BatchEntry::Notification(n)) => {
                        got_notification = true;
                        this.notification(n).await;
                    }
                    Err(err) => {
                        let (err, id) = err.into_parts();
                        let rp = MethodResponse::error(id, err);
                        if let Err(err) = batch_rp.append(rp) {
                            return err;
                        }
                    }
                }
            }

            // If the batch is empty and we got a notification, we return an empty response.
            if batch_rp.is_empty() && got_notification {
                MethodResponse::notification()
            }
            // An empty batch is regarded as an invalid request here.
            else {
                MethodResponse::from_batch(batch_rp.finish())
            }
        }
    }

    fn notification<'a>(
        &self,
        n: Notification<'a>,
    ) -> impl Future<Output = Self::NotificationResponse> + Send + 'a {
        self.inner.notification(n)
    }
}

#[derive(Debug, Clone, Copy)]
enum ForwardReason {
    PreBedrock,
    UnknownHash,
}

#[derive(Debug)]
struct HistoricalRpcInner<P> {
    /// Provider used to determine if a block is pre-bedrock
    provider: P,
    /// Client used to forward historical requests
    client: HistoricalRpcClient,
    /// Bedrock transition block number
    bedrock_block: BlockNumber,
    /// [MANTLE] Ids of filters that forwarded `eth_newFilter` calls installed on the historical
    /// endpoint. Polling or removing such a filter has to reach the same endpoint.
    historical_filters: Mutex<LruMap<String, (), ByLength>>,
    /// [MANTLE] Transaction hashes the historical endpoint recently reported missing, with the
    /// time of the report. Clients poll a pending transaction until it is included, and each
    /// poll would otherwise query the historical endpoint before the local pool.
    missing_transactions: Mutex<LruMap<B256, Instant, ByLength>>,
    /// [MANTLE] Slots for requests in flight to the historical endpoint, see
    /// [`MAX_CONCURRENT_HISTORICAL_REQUESTS`].
    permits: Semaphore,
}

impl<P> HistoricalRpcInner<P> {
    fn new(provider: P, client: HistoricalRpcClient, bedrock_block: BlockNumber) -> Self {
        Self {
            provider,
            client,
            bedrock_block,
            historical_filters: Mutex::new(LruMap::new(ByLength::new(MAX_HISTORICAL_FILTERS))),
            missing_transactions: Mutex::new(LruMap::new(ByLength::new(MAX_MISSING_TRANSACTIONS))),
            permits: Semaphore::new(MAX_CONCURRENT_HISTORICAL_REQUESTS),
        }
    }
}

impl<P> HistoricalRpcInner<P>
where
    P: BlockReaderIdExt + TransactionsProvider + Send + Sync + Clone,
{
    /// Checks if a request should be forwarded to the historical endpoint (synchronous check).
    fn should_forward_request(&self, req: &Request<'_>) -> bool {
        self.forward_reason(req).is_some()
    }

    /// Distinguishes known historical requests from best-effort lookups for unknown hashes.
    fn forward_reason(&self, req: &Request<'_>) -> Option<ForwardReason> {
        match req.method_name() {
            "debug_traceTransaction" |
            "eth_getTransactionByHash" |
            "eth_getTransactionReceipt" |
            "eth_getRawTransactionByHash" => self.transaction_forward_reason(req),
            // [MANTLE] Raw transaction reads by hash follow the same rule.
            "debug_getRawTransaction" => self.transaction_forward_reason(req),
            // [MANTLE] Fee history is routed by the earliest block of its range.
            "eth_feeHistory" => {
                self.should_forward_fee_history(req).then_some(ForwardReason::PreBedrock)
            }
            // [MANTLE] A filter installed on the historical endpoint is only known there, so its
            // answers, errors included, come from there.
            "eth_getFilterChanges" | "eth_getFilterLogs" | "eth_uninstallFilter" => {
                self.is_historical_filter(req).then_some(ForwardReason::PreBedrock)
            }
            method => self.block_forward_reason(method, req),
        }
    }

    /// Checks if a request should be forwarded to the historical endpoint and returns
    /// the response if it was forwarded.
    async fn maybe_forward_request(&self, req: &Request<'_>) -> Option<MethodResponse> {
        let reason = self.forward_reason(req)?;
        let response = self.forward_to_historical(req).await?;
        // Unknown hashes may be pending or absent; a failed history lookup still allows local RPC.
        if !response.is_success() && matches!(reason, ForwardReason::UnknownHash) {
            return None;
        }
        Some(response)
    }

    /// Determines if a transaction request should be forwarded
    fn transaction_forward_reason(&self, req: &Request<'_>) -> Option<ForwardReason> {
        parse_transaction_hash_from_params(&req.params())
            .ok()
            .and_then(|tx_hash| {
                // Check if we can find the transaction locally and get its metadata
                match self.provider.transaction_by_hash_with_meta(tx_hash) {
                    Ok(Some((_, meta))) => {
                        // Transaction found - check if it's pre-bedrock based on block number
                        let is_pre_bedrock = meta.block_number < self.bedrock_block;
                        if is_pre_bedrock {
                            debug!(
                                target: "rpc::historical",
                                ?tx_hash,
                                block_num = meta.block_number,
                                bedrock = self.bedrock_block,
                                "transaction found in pre-bedrock block, forwarding to historical endpoint"
                            );
                        }
                        is_pre_bedrock.then_some(ForwardReason::PreBedrock)
                    }
                    _ => {
                        // [MANTLE] The endpoint recently reported this hash missing; only the
                        // local handler can still find it, e.g. as a pending transaction.
                        if self.recently_missing(tx_hash) {
                            return None;
                        }
                        // Transaction not found locally, optimistically forward to historical endpoint
                        debug!(
                            target: "rpc::historical",
                            ?tx_hash,
                            "transaction not found locally, forwarding to historical endpoint"
                        );
                        Some(ForwardReason::UnknownHash)
                    }
                }
            })
    }

    /// [MANTLE] Returns true if the historical endpoint reported the transaction missing within
    /// [`MISSING_TRANSACTION_TTL`].
    fn recently_missing(&self, tx_hash: B256) -> bool {
        let mut missing = self.missing_transactions.lock();
        let Some(reported) = missing.peek(&tx_hash) else { return false };
        if reported.elapsed() < MISSING_TRANSACTION_TTL {
            return true;
        }
        missing.remove(&tx_hash);
        false
    }

    /// [MANTLE] Returns true if the filter id in the first parameter belongs to a filter
    /// installed on the historical endpoint.
    fn is_historical_filter(&self, req: &Request<'_>) -> bool {
        req.params()
            .one::<String>()
            .is_ok_and(|id| self.historical_filters.lock().get(&id).is_some())
    }

    /// Determines if a block-based request should be forwarded
    fn block_forward_reason(&self, method: &str, req: &Request<'_>) -> Option<ForwardReason> {
        let maybe_block_id = extract_block_id_for_method(method, &req.params());

        maybe_block_id.and_then(|block_id| self.block_id_forward_reason(block_id))
    }

    /// [MANTLE] Routes the entire fee history range using its earliest requested block.
    fn should_forward_fee_history(&self, req: &Request<'_>) -> bool {
        let params = req.params();
        let mut params = params.sequence();
        let (Ok(count), Ok(newest)) = (params.next::<U64>(), params.next::<BlockNumberOrTag>())
        else {
            return false;
        };
        let Some(offset) = count.to::<u64>().checked_sub(1) else { return false };
        let newest = if newest.is_pending() { BlockNumberOrTag::Latest } else { newest };
        self.provider
            .block_number_for_id(newest.into())
            .ok()
            .flatten()
            .is_some_and(|newest| newest.saturating_sub(offset) < self.bedrock_block)
    }

    /// Determines whether a block is historical or its hash is unknown locally.
    fn block_id_forward_reason(&self, block_id: BlockId) -> Option<ForwardReason> {
        match self.provider.block_number_for_id(block_id) {
            Ok(Some(num)) => {
                debug!(
                    target: "rpc::historical",
                    ?block_id,
                    block_num=num,
                    bedrock=self.bedrock_block,
                    "found block number"
                );
                (num < self.bedrock_block).then_some(ForwardReason::PreBedrock)
            }
            Ok(None) if block_id.is_hash() => {
                debug!(
                    target: "rpc::historical",
                    ?block_id,
                    "block hash not found locally, querying historical endpoint"
                );
                Some(ForwardReason::UnknownHash)
            }
            _ => {
                debug!(
                    target: "rpc::historical",
                    ?block_id,
                    "could not determine block number; not forwarding"
                );
                None
            }
        }
    }

    /// Forwards a request to the historical endpoint
    async fn forward_to_historical(&self, req: &Request<'_>) -> Option<MethodResponse> {
        debug!(
            target: "rpc::historical",
            method = %req.method_name(),
            params=?req.params(),
            "forwarding request to historical endpoint"
        );

        // [MANTLE] Hold a slot for the whole exchange, stitching included; see
        // `MAX_CONCURRENT_HISTORICAL_REQUESTS`.
        let _permit = if takes_forwarding_slot(req.method_name()) {
            Some(self.permits.acquire().await.ok()?)
        } else {
            None
        };

        let params = req.params();
        let params_str = params.as_str().unwrap_or("[]");

        // [MANTLE] Parameters and results pass through as raw JSON, so values such as
        // floating-point fee ratios reach the caller exactly as the endpoint wrote them.
        let params = serde_json::from_str::<Box<RawValue>>(params_str).ok()?;

        // [MANTLE] Forget the filter even if the endpoint fails to remove it: it expires there
        // on its own, and a retry is then answered locally as an unknown filter.
        if req.method_name() == "eth_uninstallFilter" &&
            let Ok(id) = req.params().one::<String>()
        {
            self.historical_filters.lock().remove(&id);
        }

        let raw = match self.client.request::<_, Box<RawValue>>(req.method_name(), params).await {
            Ok(raw) => raw,
            // l2geth doesn't serve `eth_getBlockReceipts`; stitch the response from per-tx
            // receipts instead.
            Err(err)
                if req.method_name() == "eth_getBlockReceipts" && is_method_not_found(&err) =>
            {
                debug!(
                    target: "rpc::historical",
                    "historical endpoint lacks eth_getBlockReceipts, stitching from per-transaction receipts"
                );
                return Some(self.stitch_block_receipts(req).await);
            }
            Err(err) => {
                warn!(
                    target: "rpc::historical",
                    method = %req.method_name(),
                    %err,
                    "historical endpoint request failed"
                );
                // [MANTLE] Answered as a local answer over the same limit would be.
                if let Some(limit) = response_too_large(&err) {
                    return Some(MethodResponse::error(req.id.clone(), oversized_response(limit)));
                }
                let error = match err {
                    Error::TransportError(alloy_transport::TransportError::ErrorResp(error)) => {
                        jsonrpsee_types::ErrorObject::owned(
                            i32::try_from(error.code)
                                .unwrap_or(jsonrpsee_types::error::INTERNAL_ERROR_CODE),
                            error.message,
                            error.data,
                        )
                    }
                    _ => jsonrpsee_types::ErrorObject::owned(
                        jsonrpsee_types::error::INTERNAL_ERROR_CODE,
                        "historical RPC request failed",
                        None::<()>,
                    ),
                };
                return Some(MethodResponse::error(req.id.clone(), error));
            }
        };

        // A history miss may still be a local pending or preconfirmed transaction.
        // Some historical clients encode a missing raw transaction as empty bytes.
        let missing = match req.method_name() {
            "eth_getRawTransactionByHash" | "debug_getRawTransaction" => {
                matches!(raw.get(), "null" | r#""0x""#)
            }
            "eth_getTransactionByHash" | "eth_getTransactionReceipt" => raw.get() == "null",
            _ => false,
        };
        if missing {
            // [MANTLE] Look the hash up locally only for a while, see `recently_missing`.
            if let Ok(tx_hash) = parse_transaction_hash_from_params(&req.params()) {
                self.missing_transactions.lock().insert(tx_hash, Instant::now());
            }
            return None;
        }

        // [MANTLE] Route later calls for this filter to the endpoint that installed it.
        if req.method_name() == "eth_newFilter" &&
            let Ok(id) = serde_json::from_str::<String>(raw.get())
        {
            self.historical_filters.lock().insert(id, ());
        }

        if let Some(error) = self.exceeds_max_logs(req, &raw) {
            return Some(MethodResponse::error(req.id.clone(), error));
        }

        let payload = jsonrpsee_types::ResponsePayload::success(raw).into();
        Some(MethodResponse::response(
            req.id.clone(),
            payload,
            self.client.limits().max_response_bytes,
        ))
    }

    /// [MANTLE] Applies `--rpc.max-logs-per-response` to a forwarded log query with the error a
    /// local query gets: a multi-block query over the limit fails and names the range to retry,
    /// which ends before the block in which the limit was crossed. A filter's range is known
    /// only to the endpoint, so `eth_getFilterLogs` takes it from the logs returned.
    fn exceeds_max_logs(&self, req: &Request<'_>, raw: &RawValue) -> Option<ErrorObjectOwned> {
        #[derive(serde::Deserialize)]
        struct LogBlock {
            #[serde(rename = "blockNumber")]
            block_number: Option<U64>,
        }

        let max_logs = self.client.limits().max_logs_per_response?;
        let filter = match req.method_name() {
            "eth_getLogs" => Some(req.params().one::<Filter>().ok()?),
            "eth_getFilterLogs" => None,
            _ => return None,
        };
        let logs = serde_json::from_str::<Vec<LogBlock>>(raw.get()).ok()?;
        if logs.len() <= max_logs {
            return None;
        }
        let block = |index: usize| logs[index].block_number.map(|number| number.to::<u64>());
        let first = block(0)?;
        let (from_block, multi_block) = match &filter {
            Some(filter) if filter.get_block_hash().is_some() => return None,
            Some(filter) => {
                let from = filter.get_from_block().unwrap_or(first);
                (from, filter.get_to_block() != Some(from))
            }
            None => (first, block(logs.len() - 1)? != first),
        };
        if !multi_block {
            return None;
        }
        let crossed_in = block(max_logs)?;
        let retry_to = if crossed_in <= from_block { from_block } else { crossed_in - 1 };
        Some(ErrorObjectOwned::owned(
            jsonrpsee_types::error::INVALID_PARAMS_CODE,
            format!(
                "query exceeds max results {max_logs}, retry with the range {from_block}-{retry_to}"
            ),
            None::<()>,
        ))
    }

    /// Serves `eth_getBlockReceipts` against a historical endpoint that lacks the method by
    /// fetching the block's transaction hashes and issuing one `eth_getTransactionReceipt` per
    /// hash. Receipts are passed through verbatim, matching what the forwarded
    /// `eth_getTransactionReceipt` returns for the same transactions.
    ///
    /// Failures produce a JSON-RPC error response instead of falling through to local handling,
    /// which cannot serve pre-bedrock receipts.
    async fn stitch_block_receipts(&self, req: &Request<'_>) -> MethodResponse {
        match self.fetch_stitched_block_receipts(req).await {
            Ok(raw) => {
                let payload = jsonrpsee_types::ResponsePayload::success(raw).into();
                MethodResponse::response(
                    req.id.clone(),
                    payload,
                    self.client.limits().max_response_bytes,
                )
            }
            Err(err) => {
                warn!(
                    target: "rpc::historical",
                    %err,
                    "failed to stitch eth_getBlockReceipts response from historical endpoint"
                );
                // Keep the client-facing message generic: the error Display may embed raw
                // responses from the internal historical endpoint.
                MethodResponse::error(
                    req.id.clone(),
                    jsonrpsee_types::ErrorObject::owned(
                        jsonrpsee_types::error::INTERNAL_ERROR_CODE,
                        "failed to fetch pre-bedrock receipts from historical endpoint",
                        None::<()>,
                    ),
                )
            }
        }
    }

    /// Assembles an `eth_getBlockReceipts` response from per-transaction receipt requests.
    ///
    /// Returns JSON `null` if the historical endpoint doesn't know the block, and `[]` for a
    /// block without transactions.
    async fn fetch_stitched_block_receipts(
        &self,
        req: &Request<'_>,
    ) -> Result<serde_json::Value, Error> {
        let block_id = parse_block_id_from_params(&req.params(), 0).ok_or_else(|| {
            Error::TransportError(TransportErrorKind::custom_str("invalid block id parameter"))
        })?;

        // `full = false` returns transaction hashes only
        let (method, block_param) = match block_id {
            BlockId::Hash(hash) => ("eth_getBlockByHash", serde_json::json!(hash.block_hash)),
            BlockId::Number(number) => ("eth_getBlockByNumber", serde_json::json!(number)),
        };
        let block =
            self.client.request::<_, serde_json::Value>(method, (block_param, false)).await?;

        if block.is_null() {
            return Ok(serde_json::Value::Null);
        }

        let tx_hashes = block
            .get("transactions")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();

        // pre-bedrock OP mainnet blocks contain at most one transaction
        let mut receipts = Vec::with_capacity(tx_hashes.len());
        for tx_hash in tx_hashes {
            let receipt = self
                .client
                .request::<_, serde_json::Value>("eth_getTransactionReceipt", (tx_hash,))
                .await?;
            if receipt.is_null() {
                return Err(Error::TransportError(TransportErrorKind::custom_str(
                    "historical endpoint returned no receipt for a block transaction",
                )));
            }
            receipts.push(receipt);
        }

        Ok(serde_json::Value::Array(receipts))
    }
}

/// [MANTLE] The error jsonrpsee gives a local answer over `--rpc.max-response-size`.
fn oversized_response(limit: usize) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(
        jsonrpsee_types::error::OVERSIZED_RESPONSE_CODE,
        jsonrpsee_types::error::OVERSIZED_RESPONSE_MSG,
        Some(format!("Exceeded max limit of {limit}")),
    )
}

/// Returns true if the given error is a JSON-RPC "method not found" error response.
fn is_method_not_found(err: &Error) -> bool {
    match err {
        Error::TransportError(err) => err
            .as_error_resp()
            .is_some_and(|resp| resp.code == jsonrpsee_types::error::METHOD_NOT_FOUND_CODE as i64),
        _ => false,
    }
}

/// Error type for parameter parsing
#[derive(Debug)]
enum ParseError {
    InvalidFormat,
    MissingParameter,
}

/// Extracts the block ID from request parameters based on the method name
fn extract_block_id_for_method(method: &str, params: &Params<'_>) -> Option<BlockId> {
    match method {
        "eth_getBlockByNumber" |
        "eth_getBlockByHash" |
        "eth_getBlockReceipts" |
        "eth_getHeaderByNumber" |
        "eth_getHeaderByHash" |
        "eth_getBlockTransactionCountByNumber" |
        "eth_getBlockTransactionCountByHash" |
        "eth_getUncleCountByBlockNumber" |
        "eth_getUncleCountByBlockHash" |
        "eth_getUncleByBlockNumberAndIndex" |
        "eth_getUncleByBlockHashAndIndex" |
        "eth_getTransactionByBlockNumberAndIndex" |
        "eth_getTransactionByBlockHashAndIndex" |
        "eth_getRawTransactionByBlockNumberAndIndex" |
        "eth_getRawTransactionByBlockHashAndIndex" |
        "debug_traceBlockByNumber" |
        "debug_traceBlockByHash" => parse_block_id_from_params(params, 0),
        // [MANTLE] Raw block data, which the Mantle proxyd sidecar also routes by height.
        "debug_getRawHeader" | "debug_getRawBlock" | "debug_getRawReceipts" => {
            parse_block_id_from_params(params, 0)
        }
        "eth_getBalance" |
        "eth_getCode" |
        "eth_getTransactionCount" |
        "eth_call" |
        "eth_estimateGas" |
        "eth_createAccessList" |
        "debug_traceCall" => parse_block_id_from_params(params, 1),
        // [MANTLE] Simulation runs on top of the given block's state, like `eth_call`.
        "eth_simulateV1" => parse_block_id_from_params(params, 1),
        "eth_getStorageAt" | "eth_getProof" => parse_block_id_from_params(params, 2),
        // [MANTLE] Log queries and log filters are routed by the first block of their range.
        "eth_getLogs" | "eth_newFilter" => {
            let filter: Filter = params.one().ok()?;
            filter
                .block_option
                .get_from_block()
                .copied()
                .map(BlockId::from)
                .or_else(|| filter.get_block_hash().map(BlockId::from))
        }
        _ => None,
    }
}

/// Parses a `BlockId` from the given parameters at the specified position.
fn parse_block_id_from_params(params: &Params<'_>, position: usize) -> Option<BlockId> {
    let values: Vec<serde_json::Value> = params.parse().ok()?;
    let val = values.into_iter().nth(position)?;
    serde_json::from_value::<BlockId>(val).ok()
}

/// Parses a transaction hash from the first parameter.
fn parse_transaction_hash_from_params(params: &Params<'_>) -> Result<B256, ParseError> {
    let values: Vec<serde_json::Value> = params.parse().map_err(|_| ParseError::InvalidFormat)?;
    let val = values.into_iter().next().ok_or(ParseError::MissingParameter)?;
    serde_json::from_value::<B256>(val).map_err(|_| ParseError::InvalidFormat)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_eips::{BlockId, BlockNumberOrTag};
    use alloy_json_rpc::{ErrorPayload, RequestPacket, ResponsePacket};
    use alloy_transport::{
        TransportError, TransportFut,
        mock::{Asserter, MockTransport},
    };
    use jsonrpsee::types::Params;
    use jsonrpsee_core::middleware::layer::Either;
    use jsonrpsee_types::Id;
    use reth_node_builder::rpc::RethRpcMiddleware;
    use reth_storage_api::noop::NoopProvider;
    use serde_json::json;
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use tower::layer::util::Identity;

    /// A history miss must allow the local transaction handler to inspect pending sources.
    #[tokio::test]
    async fn transaction_lookup_falls_through_only_on_miss() {
        let hash = B256::from([0x11; 32]);
        let params = json!([hash]).to_string();
        for (method, result, fall_through) in [
            ("eth_getTransactionByHash", serde_json::Value::Null, true),
            ("eth_getTransactionByHash", json!({"hash": hash}), false),
            ("eth_getRawTransactionByHash", serde_json::Value::Null, true),
            ("eth_getRawTransactionByHash", json!("0x"), true),
            ("eth_getRawTransactionByHash", json!("0xbeef"), false),
            ("eth_getTransactionReceipt", serde_json::Value::Null, true),
            ("eth_getTransactionReceipt", json!({"transactionHash": hash}), false),
        ] {
            let asserter = Asserter::new();
            asserter.push_success(&result);
            let historical = mocked_historical(asserter);
            let response = historical.maybe_forward_request(&owned_request(method, &params)).await;
            if fall_through {
                assert!(
                    response.is_none(),
                    "history miss must not hide a local pending transaction"
                );
            } else {
                assert_eq!(result_of(&response.unwrap()), result);
            }
        }
    }

    fn method_not_found_payload() -> ErrorPayload {
        ErrorPayload {
            code: jsonrpsee_types::error::METHOD_NOT_FOUND_CODE as i64,
            message: "the method eth_getBlockReceipts does not exist/is not available".into(),
            data: None,
        }
    }

    fn mocked_historical(asserter: Asserter) -> HistoricalRpcInner<NoopProvider> {
        HistoricalRpcInner::new(
            NoopProvider::default(),
            HistoricalRpcClient::with_client(
                RpcClient::mocked(asserter),
                HistoricalRpcLimits::default(),
            ),
            105235063,
        )
    }

    /// Shared log of outbound `(method, params)` pairs captured by [`RecordingTransport`].
    type RequestLog = Arc<Mutex<Vec<(String, serde_json::Value)>>>;

    /// A [`MockTransport`] wrapper that records outbound request methods and params, so tests
    /// can assert what the stitching logic sends upstream (the FIFO mock alone checks neither).
    #[derive(Clone, Debug)]
    struct RecordingTransport {
        inner: MockTransport,
        requests: RequestLog,
    }

    impl tower::Service<RequestPacket> for RecordingTransport {
        type Response = ResponsePacket;
        type Error = TransportError;
        type Future = TransportFut<'static>;

        fn poll_ready(
            &mut self,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            tower::Service::poll_ready(&mut self.inner, cx)
        }

        fn call(&mut self, req: RequestPacket) -> Self::Future {
            if let RequestPacket::Single(single) = &req {
                let params = single
                    .params()
                    .map(|raw| serde_json::from_str(raw.get()).unwrap())
                    .unwrap_or(serde_json::Value::Null);
                self.requests.lock().unwrap().push((single.method().to_string(), params));
            }
            tower::Service::call(&mut self.inner, req)
        }
    }

    fn recorded_historical(asserter: Asserter) -> (HistoricalRpcInner<NoopProvider>, RequestLog) {
        let requests = RequestLog::default();
        let transport =
            RecordingTransport { inner: MockTransport::new(asserter), requests: requests.clone() };
        let historical = HistoricalRpcInner::new(
            NoopProvider::default(),
            HistoricalRpcClient::with_client(
                RpcClient::new(transport, true),
                HistoricalRpcLimits::default(),
            ),
            105235063,
        );
        (historical, requests)
    }

    fn recorded_requests(log: &RequestLog) -> Vec<(String, serde_json::Value)> {
        log.lock().unwrap().clone()
    }

    fn owned_request(method: &str, params: &str) -> Request<'static> {
        Request::owned(
            method.to_string(),
            Some(serde_json::value::RawValue::from_string(params.to_string()).unwrap()),
            Id::Number(1),
        )
    }

    fn result_of(resp: &MethodResponse) -> serde_json::Value {
        let json: serde_json::Value = serde_json::from_str(resp.as_json().get()).unwrap();
        json.get("result").cloned().unwrap()
    }

    fn error_message_of(resp: &MethodResponse) -> String {
        let json: serde_json::Value = serde_json::from_str(resp.as_json().get()).unwrap();
        json["error"]["message"].as_str().unwrap().to_string()
    }

    /// A [`tracing::Subscriber`] that counts WARN-level events.
    struct WarnCounter {
        warns: Arc<AtomicUsize>,
    }

    impl tracing::Subscriber for WarnCounter {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::WARN
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                self.warns.fetch_add(1, Ordering::SeqCst);
            }
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// Runs `fut` on a current-thread runtime and returns the number of WARN events emitted.
    fn warns_during<F: Future<Output = ()>>(fut: F) -> usize {
        let warns = Arc::new(AtomicUsize::new(0));
        // While only one dispatcher is alive, tracing-core caches a callsite's interest from
        // whichever thread registers it first. A concurrent test without a subscriber can
        // then register a shared `warn!` as "never" for every thread, including this one.
        // A second live dispatcher makes every registration consult `WarnCounter` too.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        tracing::subscriber::with_default(WarnCounter { warns: warns.clone() }, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(fut)
        });
        warns.load(Ordering::SeqCst)
    }

    /// Failed unknown-hash lookups use local RPC; known history keeps the remote error.
    #[tokio::test]
    async fn history_failure_falls_back_only_for_unknown_hashes() {
        let hash = B256::from([0x11; 32]);
        for (method, params, known_history) in [
            ("eth_getTransactionByHash", json!([hash]), false),
            ("eth_getRawTransactionByHash", json!([hash]), false),
            ("eth_getTransactionReceipt", json!([hash]), false),
            ("debug_traceTransaction", json!([hash]), false),
            ("eth_getBlockByHash", json!([hash, false]), false),
            ("eth_getBlockReceipts", json!([hash]), false),
            ("eth_getBlockByNumber", json!(["0x64", false]), true),
            ("eth_getBlockReceipts", json!(["0x64"]), true),
        ] {
            for local in [serde_json::Value::Null, json!("0xbeef")] {
                let asserter = Asserter::new();
                asserter.push_failure(ErrorPayload {
                    code: -32077,
                    message: "history unavailable".into(),
                    data: Some(serde_json::value::to_raw_value(&json!("0xbeef")).unwrap()),
                });
                let middleware = jsonrpsee_core::middleware::RpcServiceBuilder::new()
                    .layer(HistoricalRpc { inner: Arc::new(mocked_historical(asserter)) });
                let server = jsonrpsee::server::Server::builder()
                    .set_rpc_middleware(middleware)
                    .build("127.0.0.1:0")
                    .await
                    .unwrap();
                let client = HistoricalRpcClient::new(
                    &format!("http://{}", server.local_addr().unwrap()),
                    HistoricalRpcLimits::default(),
                )
                .unwrap();
                let mut module = jsonrpsee::RpcModule::new(local.clone());
                module.register_method(method, |_, local, _| local.clone()).unwrap();
                let handle = server.start(module);
                let response = client.request::<_, serde_json::Value>(method, params.clone()).await;
                if known_history {
                    let Error::TransportError(error) = response.unwrap_err() else {
                        panic!("expected RPC error")
                    };
                    let error = error.as_error_resp().unwrap();
                    assert_eq!(error.code, -32077);
                    assert_eq!(error.message, "history unavailable");
                    assert_eq!(error.data.as_ref().unwrap().get(), r#""0xbeef""#);
                } else {
                    assert_eq!(response.unwrap(), local);
                }
                handle.stop().unwrap();
                handle.stopped().await;
            }
        }
    }

    #[test]
    fn check_historical_rpc() {
        fn assert_historical_rpc<T: RethRpcMiddleware>() {}
        assert_historical_rpc::<HistoricalRpc<NoopProvider>>();
        assert_historical_rpc::<Either<HistoricalRpc<NoopProvider>, Identity>>();
    }

    /// Tests that block-number-parameterized methods extract the block id from the first
    /// parameter.
    #[test]
    fn extracts_block_id_for_block_number_methods() {
        for (method, params_str) in [
            ("eth_getBlockReceipts", r#"["0x64"]"#),
            ("eth_getHeaderByNumber", r#"["0x64"]"#),
            ("eth_getBlockTransactionCountByNumber", r#"["0x64"]"#),
            ("eth_getUncleCountByBlockNumber", r#"["0x64"]"#),
            ("eth_getUncleByBlockNumberAndIndex", r#"["0x64", "0x0"]"#),
            ("eth_getTransactionByBlockNumberAndIndex", r#"["0x64", "0x0"]"#),
            ("eth_getRawTransactionByBlockNumberAndIndex", r#"["0x64", "0x0"]"#),
        ] {
            let params = Params::new(Some(params_str));
            assert_eq!(
                extract_block_id_for_method(method, &params).unwrap(),
                BlockId::Number(BlockNumberOrTag::Number(100)),
                "{method}"
            );
        }
    }

    /// Tests that block-hash-parameterized methods extract the block id from the first parameter.
    #[test]
    fn extracts_block_id_for_block_hash_methods() {
        let hash = "0xdbdfa0f88b2cf815fdc1621bd20c2bd2b0eed4f0c56c9be2602957b5a60ec702";
        for (method, params_str) in [
            ("eth_getBlockReceipts", format!(r#"["{hash}"]"#)),
            ("eth_getHeaderByHash", format!(r#"["{hash}"]"#)),
            ("eth_getBlockTransactionCountByHash", format!(r#"["{hash}"]"#)),
            ("eth_getUncleCountByBlockHash", format!(r#"["{hash}"]"#)),
            ("eth_getUncleByBlockHashAndIndex", format!(r#"["{hash}", "0x0"]"#)),
            ("eth_getTransactionByBlockHashAndIndex", format!(r#"["{hash}", "0x0"]"#)),
            ("eth_getRawTransactionByBlockHashAndIndex", format!(r#"["{hash}", "0x0"]"#)),
        ] {
            let params = Params::new(Some(&params_str));
            assert_eq!(
                extract_block_id_for_method(method, &params).unwrap(),
                BlockId::Hash(hash.parse::<B256>().unwrap().into()),
                "{method}"
            );
        }
    }

    /// Tests that various valid id types can be parsed from the first parameter.
    #[test]
    fn parses_block_id_from_first_param() {
        // Test with a block number
        let params_num = Params::new(Some(r#"["0x64"]"#)); // 100
        assert_eq!(
            parse_block_id_from_params(&params_num, 0).unwrap(),
            BlockId::Number(BlockNumberOrTag::Number(100))
        );

        // Test with the "earliest" tag
        let params_tag = Params::new(Some(r#"["earliest"]"#));
        assert_eq!(
            parse_block_id_from_params(&params_tag, 0).unwrap(),
            BlockId::Number(BlockNumberOrTag::Earliest)
        );
    }

    /// Tests that the function correctly parses from a position other than 0.
    #[test]
    fn parses_block_id_from_second_param() {
        let params =
            Params::new(Some(r#"["0x0000000000000000000000000000000000000000", "latest"]"#));
        let result = parse_block_id_from_params(&params, 1).unwrap();
        assert_eq!(result, BlockId::Number(BlockNumberOrTag::Latest));
    }

    /// Tests that the function returns nothing if the parameter is missing or empty.
    #[test]
    fn defaults_to_latest_when_param_is_missing() {
        let params = Params::new(Some(r#"["0x0000000000000000000000000000000000000000"]"#));
        let result = parse_block_id_from_params(&params, 1);
        assert!(result.is_none());
    }

    /// Tests that the function doesn't parse anything if the parameter is not a valid block id.
    #[test]
    fn returns_error_for_invalid_input() {
        let params = Params::new(Some(r#"[true]"#));
        let result = parse_block_id_from_params(&params, 0);
        assert!(result.is_none());
    }

    /// Tests that transaction hashes can be parsed from params.
    #[test]
    fn parses_transaction_hash_from_params() {
        let hash = "0xdbdfa0f88b2cf815fdc1621bd20c2bd2b0eed4f0c56c9be2602957b5a60ec702";
        let params_str = format!(r#"["{hash}"]"#);
        let params = Params::new(Some(&params_str));
        let result = parse_transaction_hash_from_params(&params);
        assert!(result.is_ok());
        let parsed_hash = result.unwrap();
        assert_eq!(format!("{parsed_hash:?}"), hash);
    }

    /// Tests that invalid transaction hash returns error.
    #[test]
    fn returns_error_for_invalid_tx_hash() {
        let params = Params::new(Some(r#"["not_a_hash"]"#));
        let result = parse_transaction_hash_from_params(&params);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), ParseError::InvalidFormat));
    }

    /// Tests that missing parameter returns appropriate error.
    #[test]
    fn returns_error_for_missing_parameter() {
        let params = Params::new(Some(r#"[]"#));
        let result = parse_transaction_hash_from_params(&params);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), ParseError::MissingParameter));
    }

    /// Tests that `eth_getBlockReceipts` responses from endpoints that serve the method natively
    /// are passed through unchanged by a single upstream call.
    #[tokio::test]
    async fn forwards_block_receipts_natively() {
        let asserter = Asserter::new();
        let receipts = json!([{"transactionHash": "0xabc", "status": "0x1"}]);
        asserter.push_success(&receipts);

        let (historical, requests) = recorded_historical(asserter.clone());
        let req = owned_request("eth_getBlockReceipts", r#"["0x64"]"#);
        let resp = historical.forward_to_historical(&req).await.unwrap();

        assert!(resp.is_success());
        assert_eq!(result_of(&resp), receipts);
        assert_eq!(
            recorded_requests(&requests),
            vec![("eth_getBlockReceipts".to_string(), json!(["0x64"]))],
            "expected a single upstream call"
        );
    }

    /// Tests that a method-not-found error from the historical endpoint (l2geth) stitches the
    /// response from the block's per-transaction receipts, passed through verbatim, fetching the
    /// block by number with hashes only (`full = false`) and each receipt by transaction hash.
    #[tokio::test]
    async fn stitches_block_receipts_on_method_not_found() {
        let asserter = Asserter::new();
        let tx_hash = "0x9c50bb3ba00b689fcbca3fb0837ca1af1cbd9e6b16fea8f0e4f47442dd0f78ec";
        let receipt = json!({"transactionHash": tx_hash, "status": "0x1", "l1Fee": "0x143839f0f0"});
        asserter.push_failure(method_not_found_payload());
        asserter.push_success(&json!({"number": "0x64", "transactions": [tx_hash]}));
        asserter.push_success(&receipt);

        let (historical, requests) = recorded_historical(asserter.clone());
        let req = owned_request("eth_getBlockReceipts", r#"["0x64"]"#);
        let resp = historical.forward_to_historical(&req).await.unwrap();

        assert!(resp.is_success());
        assert_eq!(result_of(&resp), json!([receipt]));
        assert_eq!(
            recorded_requests(&requests),
            vec![
                ("eth_getBlockReceipts".to_string(), json!(["0x64"])),
                ("eth_getBlockByNumber".to_string(), json!(["0x64", false])),
                ("eth_getTransactionReceipt".to_string(), json!([tx_hash])),
            ]
        );
    }

    /// Tests that stitching works for hash block ids as well, fetching the block by hash.
    #[tokio::test]
    async fn stitches_block_receipts_for_hash_param() {
        let asserter = Asserter::new();
        let block_hash = "0xdbdfa0f88b2cf815fdc1621bd20c2bd2b0eed4f0c56c9be2602957b5a60ec702";
        let tx_hash = "0x9c50bb3ba00b689fcbca3fb0837ca1af1cbd9e6b16fea8f0e4f47442dd0f78ec";
        let receipt = json!({"transactionHash": tx_hash, "status": "0x1"});
        asserter.push_failure(method_not_found_payload());
        asserter.push_success(&json!({"hash": block_hash, "transactions": [tx_hash]}));
        asserter.push_success(&receipt);

        let (historical, requests) = recorded_historical(asserter);
        let req = owned_request("eth_getBlockReceipts", &format!(r#"["{block_hash}"]"#));
        let resp = historical.forward_to_historical(&req).await.unwrap();

        assert!(resp.is_success());
        assert_eq!(result_of(&resp), json!([receipt]));
        assert_eq!(
            recorded_requests(&requests),
            vec![
                ("eth_getBlockReceipts".to_string(), json!([block_hash])),
                ("eth_getBlockByHash".to_string(), json!([block_hash, false])),
                ("eth_getTransactionReceipt".to_string(), json!([tx_hash])),
            ]
        );
    }

    /// Tests that a block without transactions stitches to an empty array without issuing any
    /// receipt requests.
    #[tokio::test]
    async fn stitches_empty_receipts_for_empty_block() {
        let asserter = Asserter::new();
        asserter.push_failure(method_not_found_payload());
        asserter.push_success(&json!({"number": "0x0", "transactions": []}));

        let (historical, requests) = recorded_historical(asserter);
        let req = owned_request("eth_getBlockReceipts", r#"["0x0"]"#);
        let resp = historical.forward_to_historical(&req).await.unwrap();

        assert!(resp.is_success());
        assert_eq!(result_of(&resp), json!([]));
        assert_eq!(
            recorded_requests(&requests),
            vec![
                ("eth_getBlockReceipts".to_string(), json!(["0x0"])),
                ("eth_getBlockByNumber".to_string(), json!(["0x0", false])),
            ]
        );
    }

    /// Tests that a block unknown to the historical endpoint stitches to `null`, mirroring what
    /// an endpoint serving `eth_getBlockReceipts` natively returns.
    #[tokio::test]
    async fn stitches_null_for_unknown_block() {
        let asserter = Asserter::new();
        asserter.push_failure(method_not_found_payload());
        asserter.push_success(&serde_json::Value::Null);

        let (historical, requests) = recorded_historical(asserter);
        let req = owned_request("eth_getBlockReceipts", r#"["0x64"]"#);
        let resp = historical.forward_to_historical(&req).await.unwrap();

        assert!(resp.is_success());
        assert_eq!(result_of(&resp), serde_json::Value::Null);
        assert_eq!(
            recorded_requests(&requests),
            vec![
                ("eth_getBlockReceipts".to_string(), json!(["0x64"])),
                ("eth_getBlockByNumber".to_string(), json!(["0x64", false])),
            ]
        );
    }

    /// Tests that a failing receipt request during stitching produces a JSON-RPC error instead
    /// of falling through to local handling, with a generic message that doesn't echo internal
    /// endpoint errors to the caller.
    #[tokio::test]
    async fn stitch_receipt_failure_returns_error() {
        let asserter = Asserter::new();
        let tx_hash = "0x9c50bb3ba00b689fcbca3fb0837ca1af1cbd9e6b16fea8f0e4f47442dd0f78ec";
        asserter.push_failure(method_not_found_payload());
        asserter.push_success(&json!({"number": "0x64", "transactions": [tx_hash]}));
        asserter.push_failure_msg("receipt fetch failed");

        let historical = mocked_historical(asserter);
        let req = owned_request("eth_getBlockReceipts", r#"["0x64"]"#);
        let resp = historical.forward_to_historical(&req).await.unwrap();

        assert!(!resp.is_success());
        assert_eq!(resp.as_error_code(), Some(jsonrpsee_types::error::INTERNAL_ERROR_CODE));
        assert_eq!(
            error_message_of(&resp),
            "failed to fetch pre-bedrock receipts from historical endpoint"
        );
    }

    /// Historical method errors must not fall through to incomplete local data.
    #[tokio::test]
    async fn method_not_found_is_returned_for_other_methods() {
        let asserter = Asserter::new();
        asserter.push_failure(method_not_found_payload());

        let historical = mocked_historical(asserter);
        let req = owned_request("eth_getHeaderByNumber", r#"["0x64"]"#);
        let response = historical.forward_to_historical(&req).await.unwrap();
        assert_eq!(response.as_error_code(), Some(jsonrpsee_types::error::METHOD_NOT_FOUND_CODE));
    }

    /// Tests that the stitched happy path emits no warnings: the method-not-found probe answer
    /// from l2geth is expected, not a failure.
    #[test]
    fn stitched_happy_path_emits_no_warnings() {
        let warns = warns_during(async {
            let asserter = Asserter::new();
            let tx_hash = "0x9c50bb3ba00b689fcbca3fb0837ca1af1cbd9e6b16fea8f0e4f47442dd0f78ec";
            asserter.push_failure(method_not_found_payload());
            asserter.push_success(&json!({"number": "0x64", "transactions": [tx_hash]}));
            asserter.push_success(&json!({"transactionHash": tx_hash, "status": "0x1"}));

            let historical = mocked_historical(asserter);
            let req = owned_request("eth_getBlockReceipts", r#"["0x64"]"#);
            let resp = historical.forward_to_historical(&req).await.unwrap();
            assert!(resp.is_success());
        });
        assert_eq!(warns, 0, "expected no warnings on the stitched happy path");
    }

    /// Tests that a stitch failure is logged exactly once, not per layer.
    #[test]
    fn stitch_failure_warns_once() {
        let warns = warns_during(async {
            let asserter = Asserter::new();
            let tx_hash = "0x9c50bb3ba00b689fcbca3fb0837ca1af1cbd9e6b16fea8f0e4f47442dd0f78ec";
            asserter.push_failure(method_not_found_payload());
            asserter.push_success(&json!({"number": "0x64", "transactions": [tx_hash]}));
            asserter.push_failure_msg("receipt fetch failed");

            let historical = mocked_historical(asserter);
            let req = owned_request("eth_getBlockReceipts", r#"["0x64"]"#);
            let resp = historical.forward_to_historical(&req).await.unwrap();
            assert!(!resp.is_success());
        });
        assert_eq!(warns, 1, "expected exactly one warning for a stitch failure");
    }

    /// A transport failure returns a generic RPC error and logs the cause once.
    #[test]
    fn forward_failure_returns_error_and_warns_once() {
        let warns = warns_during(async {
            let historical = HistoricalRpcInner::new(
                NoopProvider::default(),
                HistoricalRpcClient::new("http://127.0.0.1:0", HistoricalRpcLimits::default())
                    .unwrap(),
                105235063,
            );
            let req = owned_request("eth_getHeaderByNumber", r#"["0x64"]"#);
            let response = historical.forward_to_historical(&req).await.unwrap();
            assert_eq!(response.as_error_code(), Some(jsonrpsee_types::error::INTERNAL_ERROR_CODE));
            assert_eq!(error_message_of(&response), "historical RPC request failed");
        });
        assert_eq!(warns, 1, "expected exactly one warning for a forwarding failure");
    }

    /// [MANTLE] Raw block reads, simulation and log filters are routed by their block.
    #[test]
    fn extracts_block_id_for_mantle_routed_methods() {
        for (method, params_str) in [
            ("debug_getRawHeader", r#"["0x64"]"#),
            ("debug_getRawBlock", r#"["0x64"]"#),
            ("debug_getRawReceipts", r#"["0x64"]"#),
            ("eth_simulateV1", r#"[{"blockStateCalls": []}, "0x64"]"#),
            ("eth_newFilter", r#"[{"fromBlock": "0x64", "toBlock": "latest"}]"#),
        ] {
            let params = Params::new(Some(params_str));
            assert_eq!(
                extract_block_id_for_method(method, &params).unwrap(),
                BlockId::Number(BlockNumberOrTag::Number(100)),
                "{method}"
            );
        }
    }

    /// [MANTLE] A filter installed on the historical endpoint is polled and removed there, with
    /// the endpoint's errors returned as they are, and forgotten once removed.
    #[tokio::test]
    async fn historical_filters_stay_on_the_endpoint() {
        let asserter = Asserter::new();
        let (historical, requests) = recorded_historical(asserter.clone());
        let poll = |method| owned_request(method, r#"["0xfeed"]"#);

        asserter.push_success(&"0xfeed");
        let install =
            owned_request("eth_newFilter", r#"[{"fromBlock": "0x64", "toBlock": "0x65"}]"#);
        let installed = historical.maybe_forward_request(&install).await.unwrap();
        assert_eq!(result_of(&installed), json!("0xfeed"));

        // A filter starting at the cutoff is local, and so is polling an unknown id.
        let local = owned_request("eth_newFilter", r#"[{"fromBlock": "0x645c277"}]"#);
        assert!(historical.forward_reason(&local).is_none());
        let unknown = owned_request("eth_getFilterChanges", r#"["0xbeef"]"#);
        assert!(historical.forward_reason(&unknown).is_none());

        let logs = json!([{"blockNumber": "0x64"}]);
        for method in ["eth_getFilterLogs", "eth_getFilterChanges"] {
            asserter.push_success(&logs);
            let response = historical.maybe_forward_request(&poll(method)).await.unwrap();
            assert_eq!(result_of(&response), logs, "{method}");
        }

        asserter.push_failure(ErrorPayload {
            code: -32000,
            message: "filter not found".into(),
            data: None,
        });
        let response =
            historical.maybe_forward_request(&poll("eth_getFilterChanges")).await.unwrap();
        assert_eq!(response.as_error_code(), Some(-32000));

        asserter.push_success(&true);
        let removed = historical.maybe_forward_request(&poll("eth_uninstallFilter")).await.unwrap();
        assert_eq!(result_of(&removed), json!(true));
        assert!(historical.forward_reason(&poll("eth_getFilterChanges")).is_none());

        let methods: Vec<_> =
            recorded_requests(&requests).into_iter().map(|(method, _)| method).collect();
        assert_eq!(
            methods,
            [
                "eth_newFilter",
                "eth_getFilterLogs",
                "eth_getFilterChanges",
                "eth_getFilterChanges",
                "eth_uninstallFilter",
            ]
        );
    }

    /// [MANTLE] A hash the endpoint reported missing is looked up locally until the report
    /// expires. Hits are not remembered.
    #[tokio::test]
    async fn missing_transactions_are_not_forwarded_again() {
        let asserter = Asserter::new();
        let (historical, requests) = recorded_historical(asserter.clone());
        let hash = B256::from([0x22; 32]);
        let params = json!([hash]).to_string();

        asserter.push_success(&"0x");
        let raw = owned_request("debug_getRawTransaction", &params);
        assert!(historical.maybe_forward_request(&raw).await.is_none());
        for method in [
            "debug_getRawTransaction",
            "debug_traceTransaction",
            "eth_getRawTransactionByHash",
            "eth_getTransactionByHash",
            "eth_getTransactionReceipt",
        ] {
            let req = owned_request(method, &params);
            assert!(historical.forward_reason(&req).is_none(), "{method}");
        }
        assert_eq!(recorded_requests(&requests).len(), 1);

        let receipt = owned_request("eth_getTransactionReceipt", &params);
        let expired = Instant::now().checked_sub(MISSING_TRANSACTION_TTL).unwrap();
        historical.missing_transactions.lock().insert(hash, expired);
        assert!(matches!(historical.forward_reason(&receipt), Some(ForwardReason::UnknownHash)));

        let found = json!({"transactionHash": hash});
        asserter.push_success(&found);
        let response = historical.maybe_forward_request(&receipt).await.unwrap();
        assert_eq!(result_of(&response), found);
        assert!(historical.forward_reason(&receipt).is_some());
    }

    fn limited_historical(
        asserter: Asserter,
        limits: HistoricalRpcLimits,
    ) -> HistoricalRpcInner<NoopProvider> {
        HistoricalRpcInner::new(
            NoopProvider::default(),
            HistoricalRpcClient::with_client(RpcClient::mocked(asserter), limits),
            105235063,
        )
    }

    fn error_of(resp: &MethodResponse) -> (i64, String) {
        let json: serde_json::Value = serde_json::from_str(resp.as_json().get()).unwrap();
        (json["error"]["code"].as_i64().unwrap(), json["error"]["message"].as_str().unwrap().into())
    }

    /// [MANTLE] A forwarded multi-block log query over `--rpc.max-logs-per-response` fails with
    /// the error a local query gets; a single block, a block hash, or an answer within the
    /// limit passes through.
    #[tokio::test]
    async fn forwarded_logs_follow_max_logs_per_response() {
        let limits = HistoricalRpcLimits { max_logs_per_response: Some(2), ..Default::default() };
        let spread =
            json!([{"blockNumber": "0x1"}, {"blockNumber": "0x2"}, {"blockNumber": "0x3"}]);
        let one_block =
            json!([{"blockNumber": "0x3"}, {"blockNumber": "0x3"}, {"blockNumber": "0x3"}]);
        let block_hash = format!(r#"[{{"blockHash": "{}"}}]"#, B256::from([0x11; 32]));
        for (params, logs, expected) in [
            (r#"[{"fromBlock": "0x1", "toBlock": "0x5"}]"#, &spread, Some("1-2")),
            // The limit is crossed in the first block, so the retry range is that block.
            (r#"[{"fromBlock": "0x3", "toBlock": "0x5"}]"#, &one_block, Some("3-3")),
            (r#"[{"fromBlock": "0x1", "toBlock": "0x1"}]"#, &spread, None),
            (block_hash.as_str(), &spread, None),
        ] {
            let asserter = Asserter::new();
            asserter.push_success(logs);
            let historical = limited_historical(asserter, limits);
            let req = owned_request("eth_getLogs", params);
            let response = historical.forward_to_historical(&req).await.unwrap();
            match expected {
                Some(range) => assert_eq!(
                    error_of(&response),
                    (
                        jsonrpsee_types::error::INVALID_PARAMS_CODE as i64,
                        format!("query exceeds max results 2, retry with the range {range}")
                    ),
                    "{params}"
                ),
                None => assert_eq!(&result_of(&response), logs, "{params}"),
            }
        }

        // Within the limit.
        let asserter = Asserter::new();
        let two = json!([{"blockNumber": "0x1"}, {"blockNumber": "0x2"}]);
        asserter.push_success(&two);
        let historical = limited_historical(asserter, limits);
        let req = owned_request("eth_getLogs", r#"[{"fromBlock": "0x1", "toBlock": "0x5"}]"#);
        assert_eq!(result_of(&historical.forward_to_historical(&req).await.unwrap()), two);

        // No limit configured.
        let asserter = Asserter::new();
        asserter.push_success(&spread);
        let historical = limited_historical(
            asserter,
            HistoricalRpcLimits { max_logs_per_response: None, ..Default::default() },
        );
        assert_eq!(result_of(&historical.forward_to_historical(&req).await.unwrap()), spread);
    }

    /// [MANTLE] An answer larger than `--rpc.max-response-size` is cut off while it is read and
    /// reported with the error a local answer over the limit gets.
    #[tokio::test]
    async fn oversized_historical_answer_is_rejected() {
        let server = jsonrpsee::server::Server::builder().build("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        let mut module = jsonrpsee::RpcModule::new(());
        module.register_method("eth_getBlockByNumber", |_, _, _| "a".repeat(4096)).unwrap();
        let handle = server.start(module);

        let limits = HistoricalRpcLimits { max_response_bytes: 1024, ..Default::default() };
        let historical = HistoricalRpcInner::new(
            NoopProvider::default(),
            HistoricalRpcClient::new(&url, limits).unwrap(),
            105235063,
        );
        let req = owned_request("eth_getBlockByNumber", r#"["0x64", false]"#);
        let response = historical.maybe_forward_request(&req).await.unwrap();
        assert_eq!(
            error_of(&response),
            (
                jsonrpsee_types::error::OVERSIZED_RESPONSE_CODE as i64,
                jsonrpsee_types::error::OVERSIZED_RESPONSE_MSG.to_string()
            )
        );

        // Within the limit the answer passes through.
        let limits = HistoricalRpcLimits { max_response_bytes: 1 << 20, ..Default::default() };
        let historical = HistoricalRpcInner::new(
            NoopProvider::default(),
            HistoricalRpcClient::new(&url, limits).unwrap(),
            105235063,
        );
        let response = historical.maybe_forward_request(&req).await.unwrap();
        assert_eq!(result_of(&response), json!("a".repeat(4096)));

        handle.stop().unwrap();
        handle.stopped().await;
    }

    /// [MANTLE] An endpoint that never answers fails the request instead of holding it open.
    #[tokio::test]
    async fn silent_historical_endpoint_times_out() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        // Accept connections and keep them open without answering.
        let accept = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });

        let historical = HistoricalRpcInner::new(
            NoopProvider::default(),
            HistoricalRpcClient::with_request_timeout(
                &url,
                HistoricalRpcLimits::default(),
                Duration::from_millis(200),
            )
            .unwrap(),
            105235063,
        );
        let req = owned_request("eth_getBlockByNumber", r#"["0x64", false]"#);
        let response =
            tokio::time::timeout(Duration::from_secs(5), historical.maybe_forward_request(&req))
                .await
                .expect("request must time out on its own")
                .unwrap();
        assert_eq!(response.as_error_code(), Some(jsonrpsee_types::error::INTERNAL_ERROR_CODE));
        accept.abort();
    }

    /// [MANTLE] A receipt poll for a transaction the node does not have yet is forwarded at once,
    /// even with every forwarding slot held by slow range queries; other methods still wait.
    #[tokio::test]
    async fn receipt_poll_does_not_wait_behind_slow_log_queries() {
        let server = jsonrpsee::server::Server::builder().build("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        let mut module = jsonrpsee::RpcModule::new(());
        module
            .register_async_method("eth_getLogs", |_, _, _| async {
                tokio::time::sleep(Duration::from_secs(3)).await;
                json!([])
            })
            .unwrap();
        module.register_method("eth_getTransactionReceipt", |_, _, _| json!(null)).unwrap();
        module.register_method("eth_getTransactionByHash", |_, _, _| json!(null)).unwrap();
        module.register_method("eth_getBlockByNumber", |_, _, _| json!(null)).unwrap();
        let handle = server.start(module);
        let historical = Arc::new(HistoricalRpcInner::new(
            NoopProvider::default(),
            HistoricalRpcClient::new(&url, HistoricalRpcLimits::default()).unwrap(),
            105235063,
        ));
        let slow: Vec<_> = (0..MAX_CONCURRENT_HISTORICAL_REQUESTS)
            .map(|_| {
                let historical = historical.clone();
                tokio::spawn(async move {
                    let req =
                        owned_request("eth_getLogs", r#"[{"fromBlock": "0x1", "toBlock": "0x2"}]"#);
                    historical.maybe_forward_request(&req).await.unwrap().is_success()
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(200)).await;

        for (method, byte) in
            [("eth_getTransactionReceipt", 0x33), ("eth_getTransactionByHash", 0x34)]
        {
            let req = owned_request(method, &json!([B256::from([byte; 32])]).to_string());
            let started = Instant::now();
            assert!(historical.maybe_forward_request(&req).await.is_none(), "{method}");
            assert!(started.elapsed() < Duration::from_secs(1), "{method} waited");
        }
        // Everything else still queues for a slot.
        let block = owned_request("eth_getBlockByNumber", r#"["0x64", false]"#);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(500),
                historical.maybe_forward_request(&block)
            )
            .await
            .is_err(),
            "a block query must wait while every slot is held"
        );

        for task in slow {
            assert!(task.await.unwrap());
        }
        handle.stop().unwrap();
        handle.stopped().await;
    }

    /// [MANTLE] A batch with forwarded calls is bounded by the node's response limit as a whole,
    /// not only per call, and fails with the error a local batch over the limit gets.
    #[tokio::test]
    async fn forwarded_batch_is_bounded_as_a_whole() {
        let history = jsonrpsee::server::Server::builder().build("127.0.0.1:0").await.unwrap();
        let history_url = format!("http://{}", history.local_addr().unwrap());
        let mut module = jsonrpsee::RpcModule::new(());
        module.register_method("eth_getBlockByNumber", |_, _, _| "a".repeat(600)).unwrap();
        let history_handle = history.start(module);

        let limits = HistoricalRpcLimits { max_response_bytes: 1024, ..Default::default() };
        let middleware =
            jsonrpsee_core::middleware::RpcServiceBuilder::new().layer(HistoricalRpc {
                inner: Arc::new(HistoricalRpcInner::new(
                    NoopProvider::default(),
                    HistoricalRpcClient::new(&history_url, limits).unwrap(),
                    105235063,
                )),
            });
        let node = jsonrpsee::server::Server::builder()
            .set_rpc_middleware(middleware)
            .build("127.0.0.1:0")
            .await
            .unwrap();
        let node_url = format!("http://{}", node.local_addr().unwrap());
        let node_handle = node.start(jsonrpsee::RpcModule::new(()));

        let call = |id: u64| json!({"jsonrpc": "2.0", "id": id, "method": "eth_getBlockByNumber", "params": ["0x64", false]});
        let post = |body: serde_json::Value| {
            let url = node_url.clone();
            async move {
                reqwest::Client::new()
                    .post(url)
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body.to_string())
                    .send()
                    .await
                    .unwrap()
                    .text()
                    .await
                    .unwrap()
            }
        };

        // One forwarded answer fits; three of them together do not.
        let one: serde_json::Value = serde_json::from_str(&post(json!([call(1)])).await).unwrap();
        assert_eq!(one[0]["result"], json!("a".repeat(600)));
        let three: serde_json::Value =
            serde_json::from_str(&post(json!([call(1), call(2), call(3)])).await).unwrap();
        assert_eq!(
            three["error"]["code"],
            json!(jsonrpsee_types::error::TOO_BIG_BATCH_RESPONSE_CODE),
            "{three}"
        );

        node_handle.stop().unwrap();
        node_handle.stopped().await;
        history_handle.stop().unwrap();
        history_handle.stopped().await;
    }
}
