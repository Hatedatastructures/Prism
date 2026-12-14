// 精确列出库规定的回调 ABI。路径、符号和参数数目必须同时匹配；同文件其它宽接口仍违规。
const foreignAbiContracts = new Map();
function RegisterAbi(file, symbols) {
  for (const [name, count, contract] of symbols) {
    foreignAbiContracts.set(`${file}\0${name}`, { count, contract });
  }
}
const http3Callbacks = [
  ['CbBeginHeaders', 4, 'nghttp3_callbacks.begin_headers'],
  ['CbRecvHeader', 8, 'nghttp3_callbacks.recv_header'],
  ['CbEndHeaders', 5, 'nghttp3_callbacks.end_headers'],
  ['CbRecvData', 6, 'nghttp3_callbacks.recv_data'],
  ['CbStopSending', 5, 'nghttp3_callbacks.stop_sending'],
  ['CbEndStream', 4, 'nghttp3_callbacks.end_stream'],
];
RegisterAbi('Src/Prism/Protocols/Http/V3/Detail/Session.hpp',
  [...http3Callbacks, ['ReadResponseBody', 7, 'nghttp3_data_reader.read_data']]);
RegisterAbi('Src/Prism/Protocols/Http/V3/Client/SessionCalls.cpp',
  http3Callbacks.map(([name, count, contract]) => [`Session::${name}`, count, contract]));
RegisterAbi('Src/Prism/Protocols/Http/V3/Server/SessionOutput.cpp',
  [['Session::ReadResponseBody', 7, 'nghttp3_data_reader.read_data']]);
const http3ClientCallbacks = [
  ['BeginHeaders', 4, 'nghttp3_callbacks.begin_headers'],
  ['ReceiveHeader', 8, 'nghttp3_callbacks.recv_header'],
  ['EndHeaders', 5, 'nghttp3_callbacks.end_headers'],
  ['ReceiveData', 6, 'nghttp3_callbacks.recv_data'],
  ['StopSending', 5, 'nghttp3_callbacks.stop_sending'],
  ['EndStream', 4, 'nghttp3_callbacks.end_stream'],
  ['ResetStream', 5, 'nghttp3_callbacks.reset_stream'],
  ['ReadRequestBody', 7, 'nghttp3_data_reader.read_data'],
];
RegisterAbi('Src/Prism/Protocols/Http/V3/Detail/ClientCallApi.hpp', http3ClientCallbacks);
RegisterAbi('Src/Prism/Protocols/Http/V3/Client/Calls.cpp',
  http3ClientCallbacks.map(([name, count, contract]) => [`NativeClientCallbacks::${name}`, count, contract]));
RegisterAbi('Src/Prism/Application/Startup/Prep/BoundPrepare.hpp',
  [['SelectNativeTlsAlpn', 6, 'SSL_CTX_set_alpn_select_cb']]);
RegisterAbi('Src/Prism/Network/Transport/Detail/TlsPlane.cpp',
  [['DirectBioCtrlBridge', 4, 'BIO_meth_set_ctrl']]);
RegisterAbi('Test/Prism/Integration/Interop/HysteriaCli/Hy2Support.cpp',
  [['SelectH3', 6, 'SSL_CTX_set_alpn_select_cb']]);
RegisterAbi('Test/Prism/Integration/Interop/Trojan/TrustTun.cpp',
  [['SelectH2', 6, 'SSL_CTX_set_alpn_select_cb']]);
RegisterAbi('Test/Prism/Integration/Interop/Vmess/Xhttp.cpp',
  [['SelectH2', 6, 'SSL_CTX_set_alpn_select_cb']]);
RegisterAbi('Test/Performance/Protocol/Transport/Stream/XhttpSocketPkt.cpp',
  [['SelectH2', 6, 'SSL_CTX_set_alpn_select_cb']]);
RegisterAbi('Test/Performance/Protocol/Transport/Stream/XhttpStreamOne.cpp',
  [['SelectH2', 6, 'SSL_CTX_set_alpn_select_cb']]);
RegisterAbi('Test/Performance/Protocol/Transport/Socket/GunSockPerf.cpp',
  [['SelectH2', 6, 'SSL_CTX_set_alpn_select_cb']]);
RegisterAbi('Test/Prism/Protocols/Proxy/TrustTunnel/Session/TlsHelp.hpp',
  [['SelectH2', 6, 'SSL_CTX_set_alpn_select_cb']]);

/** 按当前文件、符号和真实参数数目返回唯一上游 ABI 契约。 */
export function GetPrismAbiContract(File, Name, Count) {
  const Contract = foreignAbiContracts.get(`${File}\0${Name}`);
  if (Contract && Contract.count === Count) return Contract;
  return undefined;
}
