/** 在 Client.yaml 所指的本机私网地址临时提供一次订阅下载。仅使用 Node 和本地 npm。 */
import {createHash, randomBytes, randomInt, timingSafeEqual} from 'node:crypto';
import {readFileSync, unlinkSync, writeFileSync} from 'node:fs';
import {createServer} from 'node:http';
import {createRequire} from 'node:module';
import {isIPv4} from 'node:net';
import {networkInterfaces} from 'node:os';
import {dirname, join, resolve} from 'node:path';
import {createInterface} from 'node:readline/promises';
import {crc32, deflateSync} from 'node:zlib';

const Require = createRequire(import.meta.url);
const QrDirectory = join(dirname(process.execPath), 'node_modules', 'npm', 'node_modules',
    'qrcode-terminal');
const Profile = readFileSync(new URL('../Client.yaml', import.meta.url));
const [Action, Output] = process.argv.slice(2);
const Lifetime = 15 * 60 * 1000;
const Hash = Data => createHash('sha256').update(Data).digest('hex');
const RandomPath = () => '/' + randomBytes(24).toString('base64url') + '/Prism.yaml';

function FindPrivateInterface() {
    const Hosts = new Set([...Profile.toString('utf8').matchAll(/^ +server: +["']?([\d.]+)["']?\s*$/gm)]
        .map(Match => Match[1]));
    const [Host] = Hosts;
    if (Hosts.size !== 1 || !isIPv4(Host) ||
        !/^(?:192\.168\.|10\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(Host)) {
        throw new Error('订阅中的节点须指向同一台私网服务器');
    }
    const Device = Object.values(networkInterfaces()).flat()
        .find(Item => !Item.internal && Item.address === Host && Item.family === 'IPv4');
    if (!Device) {
        throw new Error('本机私网地址与订阅节点不一致，请先更新 Client.yaml');
    }
    return Device;
}

function NetworkId(Address, Mask) {
    const Parts = Address.split('.');
    // 即便适配器的前缀更短，也只允许与本机处在同一个 /24 内的设备访问。
    return Mask.split('.').map((Part, Index) => Parts[Index] & (Index < 3 ? 255 : Part)).join('.');
}

function PngChunk(Type, Payload) {
    const Frame = Buffer.alloc(Payload.length + 12);
    Frame.writeUInt32BE(Payload.length);
    Frame.write(Type, 4, 'ascii');
    Payload.copy(Frame, 8);
    Frame.writeUInt32BE(crc32(Frame.subarray(4, -4)), Frame.length - 4);
    return Frame;
}

function CreateQrPng(Url) {
    const Matrix = Require(join(QrDirectory, 'vendor', 'QRCode'));
    const Level = Require(join(QrDirectory, 'vendor', 'QRCode', 'QRErrorCorrectLevel'));
    const Symbol = new Matrix(-1, Level.M);
    Symbol.addData(Url);
    Symbol.make();
    const Quiet = 4;
    const Scale = 10;
    const Side = (Symbol.getModuleCount() + 2 * Quiet) * Scale;
    const Header = Buffer.alloc(13);
    Header.writeUInt32BE(Side);
    Header.writeUInt32BE(Side, 4);
    Header[8] = 8;
    const Bitmap = Buffer.alloc(Side * (Side + 1), 255);
    for (let Row = 0; Row < Side; Row++) {
        Bitmap[Row * (Side + 1)] = 0;
    }
    for (let Row = 0; Row < Symbol.getModuleCount(); Row++) {
        for (let Col = 0; Col < Symbol.getModuleCount(); Col++) {
            if (!Symbol.isDark(Row, Col)) continue;
            for (let Pixel = 0; Pixel < Scale; Pixel++) {
                const Start = ((Row + Quiet) * Scale + Pixel) * (Side + 1) + 1 + (Col + Quiet) * Scale;
                Bitmap.fill(0, Start, Start + Scale);
            }
        }
    }
    return Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'), PngChunk('IHDR', Header),
        PngChunk('IDAT', deflateSync(Bitmap)), PngChunk('IEND', Buffer.alloc(0))]);
}

// 离线阶段只生成 PNG 和校验摘要。此进程不创建 HTTP 服务或监听端口。
function Prepare(Device, File) {
    const Port = randomInt(24000, 48000);
    const Authority = Device.address + ':' + Port;
    const Route = RandomPath();
    const Image = CreateQrPng('http://' + Authority + Route);
    const Ticket = JSON.stringify({
        Port, Image: Hash(Image), Profile: Hash(Profile), Host: Hash(Authority), Link: Hash(Route),
    });
    const Options = {flag: 'wx', mode: 0o600};
    writeFileSync(File, Image, Options);
    try {
        writeFileSync(File + '.pending', Ticket, Options);
    } catch (ErrorValue) {
        unlinkSync(File);
        throw ErrorValue;
    }
    console.log('二维码已离线生成，尚未共享。');
}

function Validate(Device, File) {
    const Ticket = JSON.parse(readFileSync(File + '.pending', 'utf8'));
    const Port = Ticket.Port;
    if (!Number.isInteger(Port) || Port < 24000 || Port >= 48000 ||
        Hash(Device.address + ':' + Port) !== Ticket.Host || Hash(Profile) !== Ticket.Profile ||
        Hash(readFileSync(File)) !== Ticket.Image || !/^[a-f0-9]{64}$/.test(Ticket.Link)) {
        throw new Error('订阅、主机或二维码已变更');
    }
    return {Port, Digest: Buffer.from(Ticket.Link, 'hex')};
}

async function Confirm() {
    if (!process.stdin.isTTY || !process.stdout.isTTY) return false;
    const Console = createInterface({input: process.stdin, output: process.stdout});
    try {
        console.log('Prism · 本机一次性订阅');
        console.log('Client.yaml 含节点凭据。只在受信任的局域网使用，HTTP 传输未加密。');
        console.log('只允许本网段下载一次。15 分钟后自动关闭，也可随时按 Ctrl+C 停止。');
        const Answer = await Console.question('输入 Y 并按回车开始分享，其他输入取消 > ');
        return Answer.trim().toUpperCase() === 'Y';
    } finally {
        Console.close();
    }
}

function Share(Device, File) {
    const Ticket = File ? Validate(Device, File) : undefined;
    const Route = Ticket ? undefined : RandomPath();
    const Digest = Ticket?.Digest ?? Buffer.from(Hash(Route), 'hex');
    const LocalNetwork = NetworkId(Device.address, Device.netmask);
    let Claimed = false;
    let Authority;
    const Server = createServer({maxHeaderSize: 4096, requestTimeout: 5000, headersTimeout: 5000},
        (Request, Response) => {
            const Peer = Request.socket.remoteAddress;
            const Path = Buffer.from(Request.url ?? '');
            Response.setHeader('Connection', 'close');
            Response.setHeader('Cache-Control', 'no-store');
            if (Claimed || !isIPv4(Peer) || NetworkId(Peer, Device.netmask) !== LocalNetwork ||
                Request.headers.host !== Authority || Request.headers.forwarded ||
                Request.headers['x-forwarded-for'] || !['GET', 'HEAD'].includes(Request.method) ||
                !timingSafeEqual(createHash('sha256').update(Path).digest(), Digest)) {
                Response.writeHead(404).end();
                return;
            }
            Response.setHeader('Content-Type', 'application/yaml; charset=utf-8');
            Response.setHeader('Content-Disposition', 'attachment; filename="Prism.yaml"');
            Response.setHeader('Content-Length', Profile.length);
            if (Request.method === 'HEAD') {
                Response.end();
                return;
            }
            Claimed = true;
            Response.once('finish', () => {
                console.log('配置已送出，分享已关闭。');
                Server.close();
                Server.closeIdleConnections();
            });
            Response.once('close', () => {
                if (!Response.writableFinished) Claimed = false;
            });
            Response.end(Profile);
        });

    Server.maxConnections = 8;
    Server.maxRequestsPerSocket = 1;
    Server.setTimeout(8000, Socket => Socket.destroy());
    Server.once('close', () => Profile.fill(0));
    Server.once('error', () => {
        console.error('订阅监听失败，请检查本机网络。');
        process.exitCode = 1;
    });
    Server.listen(Ticket?.Port ?? 0, Device.address, () => {
        Authority = Device.address + ':' + Server.address().port;
        try {
            if (File) {
                unlinkSync(File + '.pending');
                console.log('分享已开启，请用 Mihomo 扫描已生成的二维码图片。');
            } else {
                Require(QrDirectory).generate('http://' + Authority + Route, {small: true});
                console.log('分享已开启，请用 Mihomo 扫描上方二维码。');
            }
            console.log('请保留此窗口，等待手机完成下载。');
        } catch {
            console.error('分享准备失败，已停止。请检查文件和本机 npm 安装。');
            Server.close();
            process.exitCode = 1;
            return;
        }
        setTimeout(() => {
            console.log('分享已到期。');
            Server.close();
            Server.closeAllConnections();
        }, Lifetime).unref();
    });
}

try {
    const Device = FindPrivateInterface();
    const File = Output && Output.endsWith('.png') ? resolve(Output) : undefined;
    if (Action === '--prepare' && File) {
        Prepare(Device, File);
        Profile.fill(0);
    } else if (!Action || (Action === '--activate' && File)) {
        if (await Confirm()) {
            Share(Device, File);
        } else {
            Profile.fill(0);
            console.log('没有开启分享。需要在本机交互终端确认。');
        }
    } else {
        throw new Error('参数错误');
    }
} catch {
    Profile.fill(0);
    console.error('未开启分享。请核对本机网络、Client.yaml 和二维码。可运行 node Scripts/ClientImport.mjs 生成新码。');
    process.exitCode = 1;
}
