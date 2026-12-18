/**
 * @file 零依赖 ISO/IEC 18004 QR 码字节模式编码器（Version 1..40，纠错等级 L/M），输出矩阵与 SVG 路径。
 */

/** @brief 编码后的二维码方阵数据。 */
export type QrMatrix = Readonly<{
    Version: number;
    Size: number;
    Modules: readonly boolean[];
}>;

/** @brief 纠错等级。 */
export type QrErrorLevel = 'L' | 'M';

// 每版本纠错码字配置：[总码字数, 纠错块总码字数(每块), 组1块数, 组1数据码字, 组2块数, 组2数据码字]
type EccSpec = readonly [EcPerBlock: number, G1Blocks: number, G1Data: number, G2Blocks: number, G2Data: number];

const EccTableM: readonly EccSpec[] = [
    [10, 1, 16, 0, 0],
    [16, 1, 28, 0, 0],
    [26, 1, 44, 0, 0],
    [18, 2, 32, 0, 0],
    [24, 2, 43, 0, 0],
    [16, 4, 27, 0, 0],
    [18, 4, 31, 0, 0],
    [22, 2, 38, 2, 39],
    [22, 3, 36, 2, 37],
    [26, 4, 43, 1, 44],
    [30, 1, 50, 4, 51],
    [22, 6, 36, 2, 37],
    [22, 8, 37, 1, 38],
    [24, 4, 40, 5, 41],
    [24, 5, 41, 5, 42],
    [28, 7, 45, 3, 46],
    [28, 10, 46, 1, 47],
    [26, 9, 43, 4, 44],
    [26, 3, 44, 11, 45],
    [26, 3, 41, 13, 42],
    [26, 17, 42, 0, 0],
    [28, 17, 46, 0, 0],
    [28, 4, 47, 14, 48],
    [28, 6, 45, 14, 46],
    [28, 8, 47, 13, 48],
    [28, 19, 46, 4, 47],
    [28, 22, 45, 3, 46],
    [28, 3, 45, 23, 46],
    [28, 21, 45, 7, 46],
    [28, 19, 47, 10, 48],
    [28, 2, 46, 29, 47],
    [28, 10, 46, 23, 47],
    [28, 14, 46, 21, 47],
    [28, 14, 46, 23, 47],
    [28, 12, 47, 26, 48],
    [28, 6, 47, 34, 48],
    [28, 29, 46, 14, 47],
    [28, 13, 46, 32, 47],
    [28, 40, 47, 7, 48],
    [28, 18, 47, 31, 48],
];

const EccTableL: readonly EccSpec[] = [
    [7, 1, 19, 0, 0],
    [10, 1, 34, 0, 0],
    [15, 1, 55, 0, 0],
    [20, 1, 80, 0, 0],
    [26, 1, 108, 0, 0],
    [18, 2, 68, 0, 0],
    [20, 2, 78, 0, 0],
    [24, 2, 97, 0, 0],
    [30, 2, 116, 0, 0],
    [18, 2, 68, 2, 69],
    [20, 4, 81, 0, 0],
    [24, 2, 92, 2, 93],
    [26, 4, 107, 0, 0],
    [30, 3, 115, 1, 116],
    [22, 5, 87, 1, 88],
    [24, 5, 98, 1, 99],
    [28, 1, 107, 5, 108],
    [30, 5, 120, 1, 121],
    [28, 3, 113, 4, 114],
    [28, 3, 107, 5, 108],
    [28, 4, 116, 4, 117],
    [28, 2, 111, 7, 112],
    [30, 4, 121, 5, 122],
    [30, 6, 117, 4, 118],
    [26, 8, 106, 4, 107],
    [28, 10, 114, 2, 115],
    [30, 8, 122, 4, 123],
    [30, 3, 117, 10, 118],
    [30, 7, 116, 7, 117],
    [30, 5, 115, 10, 116],
    [30, 13, 115, 3, 116],
    [30, 17, 115, 0, 0],
    [30, 17, 115, 1, 116],
    [30, 13, 115, 6, 116],
    [30, 12, 121, 7, 122],
    [30, 6, 121, 14, 122],
    [30, 17, 122, 4, 123],
    [30, 4, 122, 18, 123],
    [30, 20, 117, 4, 118],
    [30, 19, 118, 6, 119],
];

const AlignmentCoords: readonly (readonly number[])[] = [
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34],
    [6, 22, 38],
    [6, 24, 42],
    [6, 26, 46],
    [6, 28, 50],
    [6, 30, 54],
    [6, 32, 58],
    [6, 34, 62],
    [6, 26, 46, 66],
    [6, 26, 48, 70],
    [6, 26, 50, 74],
    [6, 30, 54, 78],
    [6, 30, 56, 82],
    [6, 30, 58, 86],
    [6, 34, 62, 90],
    [6, 28, 50, 72, 94],
    [6, 26, 50, 74, 98],
    [6, 30, 54, 78, 102],
    [6, 28, 54, 80, 106],
    [6, 32, 58, 84, 110],
    [6, 30, 58, 86, 114],
    [6, 34, 62, 90, 118],
    [6, 26, 50, 74, 98, 122],
    [6, 30, 54, 78, 102, 126],
    [6, 26, 52, 78, 104, 130],
    [6, 30, 56, 82, 108, 134],
    [6, 34, 60, 86, 112, 138],
    [6, 30, 58, 86, 114, 142],
    [6, 34, 62, 90, 118, 146],
    [6, 30, 54, 78, 102, 126, 150],
    [6, 24, 50, 76, 102, 128, 154],
    [6, 28, 54, 80, 106, 132, 158],
    [6, 32, 58, 84, 110, 136, 162],
    [6, 26, 54, 82, 110, 138, 166],
    [6, 30, 58, 86, 114, 142, 170],
];

const GfExp = new Uint8Array(512);
const GfLog = new Uint8Array(256);
(() => {
    let Value = 1;
    for (let Index = 0; Index < 255; Index++) {
        GfExp[Index] = Value;
        GfLog[Value] = Index;
        Value <<= 1;
        if (Value >= 256) Value ^= 0x11d;
    }
    for (let Index = 255; Index < 512; Index++) {
        GfExp[Index] = GfExp[Index - 255]!;
    }
})();

function GfMultiply(Left: number, Right: number): number {
    if (Left === 0 || Right === 0) return 0;
    return GfExp[GfLog[Left]! + GfLog[Right]!]!;
}

function ReedSolomonGenerator(Degree: number): Uint8Array {
    let Poly = new Uint8Array([1]);
    for (let Index = 0; Index < Degree; Index++) {
        const Next = new Uint8Array(Poly.length + 1);
        const Factor = GfExp[Index]!;
        for (let Term = 0; Term < Poly.length; Term++) {
            Next[Term] = (Next[Term]! ^ Poly[Term]!) & 0xff;
            Next[Term + 1] = (Next[Term + 1]! ^ GfMultiply(Poly[Term]!, Factor)) & 0xff;
        }
        Poly = Next;
    }
    return Poly;
}

function ReedSolomonRemainder(Data: Uint8Array, EcLength: number): Uint8Array {
    const Generator = ReedSolomonGenerator(EcLength);
    const Remainder = new Uint8Array(EcLength);
    for (const Byte of Data) {
        const Factor = Byte ^ Remainder[0]!;
        Remainder.copyWithin(0, 1);
        Remainder[EcLength - 1] = 0;
        if (Factor !== 0) {
            for (let Index = 0; Index < EcLength; Index++) {
                Remainder[Index] = (Remainder[Index]! ^ GfMultiply(Generator[Index + 1]!, Factor)) & 0xff;
            }
        }
    }
    return Remainder;
}

function SelectVersion(ByteLength: number, Level: QrErrorLevel): Readonly<{ Version: number; Spec: EccSpec }> {
    const Table = Level === 'M' ? EccTableM : EccTableL;
    for (let Version = 1; Version <= 40; Version++) {
        const Spec = Table[Version - 1]!;
        const TotalDataBytes = Spec[1] * Spec[2] + Spec[3] * Spec[4];
        const CountBits = Version < 10 ? 8 : 16;
        const RequiredBits = 4 + CountBits + ByteLength * 8;
        if (RequiredBits <= TotalDataBytes * 8) {
            return { Version, Spec };
        }
    }
    throw new Error('二维码内容超出最大容量限制');
}

function BuildCodewords(Bytes: Uint8Array, Version: number, Spec: EccSpec): Uint8Array {
    const [EcPerBlock, G1Blocks, G1Data, G2Blocks, G2Data] = Spec;
    const TotalDataBytes = G1Blocks * G1Data + G2Blocks * G2Data;
    const Bits: number[] = [];
    const PushBits = (Value: number, Length: number): void => {
        for (let Shift = Length - 1; Shift >= 0; Shift--) Bits.push((Value >>> Shift) & 1);
    };

    PushBits(0b0100, 4); // 字节模式
    PushBits(Bytes.length, Version < 10 ? 8 : 16);
    for (const Byte of Bytes) PushBits(Byte, 8);

    const CapacityBits = TotalDataBytes * 8;
    const Terminator = Math.min(4, CapacityBits - Bits.length);
    for (let Index = 0; Index < Terminator; Index++) Bits.push(0);
    while (Bits.length % 8 !== 0) Bits.push(0);

    const DataBytes = new Uint8Array(TotalDataBytes);
    let ByteOffset = 0;
    for (let Bit = 0; Bit < Bits.length; Bit += 8) {
        let Byte = 0;
        for (let Offset = 0; Offset < 8; Offset++) Byte = (Byte << 1) | Bits[Bit + Offset]!;
        DataBytes[ByteOffset++] = Byte;
    }
    let PadToggle = false;
    while (ByteOffset < TotalDataBytes) {
        DataBytes[ByteOffset++] = PadToggle ? 0x11 : 0xec;
        PadToggle = !PadToggle;
    }

    const DataBlocks: Uint8Array[] = [];
    const EcBlocks: Uint8Array[] = [];
    let Cursor = 0;
    for (let Block = 0; Block < G1Blocks; Block++) {
        const Slice = DataBytes.subarray(Cursor, Cursor + G1Data);
        Cursor += G1Data;
        DataBlocks.push(Slice);
        EcBlocks.push(ReedSolomonRemainder(Slice, EcPerBlock));
    }
    for (let Block = 0; Block < G2Blocks; Block++) {
        const Slice = DataBytes.subarray(Cursor, Cursor + G2Data);
        Cursor += G2Data;
        DataBlocks.push(Slice);
        EcBlocks.push(ReedSolomonRemainder(Slice, EcPerBlock));
    }

    const MaxData = Math.max(G1Data, G2Data);
    const TotalBlocks = G1Blocks + G2Blocks;
    const Interleaved = new Uint8Array(TotalDataBytes + TotalBlocks * EcPerBlock);
    let Write = 0;
    for (let Index = 0; Index < MaxData; Index++) {
        for (const Block of DataBlocks) {
            if (Index < Block.length) Interleaved[Write++] = Block[Index]!;
        }
    }
    for (let Index = 0; Index < EcPerBlock; Index++) {
        for (const Block of EcBlocks) {
            Interleaved[Write++] = Block[Index]!;
        }
    }
    return Interleaved;
}

function FormatBits(Level: QrErrorLevel, Mask: number): number {
    const LevelCode = Level === 'L' ? 0b01 : 0b00; // ISO 18004: L=01, M=00
    const Data = (LevelCode << 3) | Mask;
    let Remainder = Data;
    for (let Index = 0; Index < 10; Index++) {
        Remainder = (Remainder << 1) ^ ((Remainder >>> 9) * 0x537);
    }
    return ((Data << 10) | Remainder) ^ 0x5412;
}

function VersionBits(Version: number): number {
    let Remainder = Version;
    for (let Index = 0; Index < 12; Index++) {
        Remainder = (Remainder << 1) ^ ((Remainder >>> 11) * 0x1f25);
    }
    return (Version << 12) | Remainder;
}

function MaskBit(Mask: number, Row: number, Col: number): boolean {
    switch (Mask) {
        case 0: return (Row + Col) % 2 === 0;
        case 1: return Row % 2 === 0;
        case 2: return Col % 3 === 0;
        case 3: return (Row + Col) % 3 === 0;
        case 4: return (Math.floor(Row / 2) + Math.floor(Col / 3)) % 2 === 0;
        case 5: return ((Row * Col) % 2) + ((Row * Col) % 3) === 0;
        case 6: return (((Row * Col) % 2) + ((Row * Col) % 3)) % 2 === 0;
        case 7: return (((Row + Col) % 2) + ((Row * Col) % 3)) % 2 === 0;
        default: return false;
    }
}

function SetupFunctionPatterns(Size: number, Version: number): Readonly<{ Modules: Uint8Array; FunctionMask: Uint8Array }> {
    const Modules = new Uint8Array(Size * Size);
    const FunctionMask = new Uint8Array(Size * Size);
    const SetFn = (Row: number, Col: number, Dark: boolean): void => {
        if (Row < 0 || Row >= Size || Col < 0 || Col >= Size) return;
        const Index = Row * Size + Col;
        Modules[Index] = Dark ? 1 : 0;
        FunctionMask[Index] = 1;
    };

    const DrawFinder = (CenterRow: number, CenterCol: number): void => {
        for (let Dr = -4; Dr <= 4; Dr++) {
            for (let Dc = -4; Dc <= 4; Dc++) {
                const Dist = Math.max(Math.abs(Dr), Math.abs(Dc));
                SetFn(CenterRow + Dr, CenterCol + Dc, Dist !== 2 && Dist !== 4);
            }
        }
    };
    DrawFinder(3, 3);
    DrawFinder(3, Size - 4);
    DrawFinder(Size - 4, 3);

    for (let Index = 0; Index < Size; Index++) {
        if (!FunctionMask[6 * Size + Index]) SetFn(6, Index, Index % 2 === 0);
        if (!FunctionMask[Index * Size + 6]) SetFn(Index, 6, Index % 2 === 0);
    }

    const Coords = AlignmentCoords[Version - 1] ?? [];
    for (let R = 0; R < Coords.length; R++) {
        for (let C = 0; C < Coords.length; C++) {
            const IsCorner =
                (R === 0 && C === 0) ||
                (R === 0 && C === Coords.length - 1) ||
                (R === Coords.length - 1 && C === 0);
            if (IsCorner) continue;
            const CenterRow = Coords[R]!;
            const CenterCol = Coords[C]!;
            for (let Dr = -2; Dr <= 2; Dr++) {
                for (let Dc = -2; Dc <= 2; Dc++) {
                    const Dist = Math.max(Math.abs(Dr), Math.abs(Dc));
                    SetFn(CenterRow + Dr, CenterCol + Dc, Dist !== 1);
                }
            }
        }
    }

    // 保留格式信息区域与固定暗模块
    for (let Index = 0; Index <= 8; Index++) {
        if (Index !== 6) {
            SetFn(8, Index, false);
            SetFn(Index, 8, false);
        }
    }
    for (let Index = 0; Index < 8; Index++) {
        SetFn(8, Size - 1 - Index, false);
        SetFn(Size - 1 - Index, 8, false);
    }
    SetFn(Size - 8, 8, true);

    if (Version >= 7) {
        const Bits = VersionBits(Version);
        for (let Index = 0; Index < 18; Index++) {
            const Dark = ((Bits >>> Index) & 1) !== 0;
            const Major = Math.floor(Index / 3);
            const Minor = Size - 11 + (Index % 3);
            SetFn(Major, Minor, Dark);
            SetFn(Minor, Major, Dark);
        }
    }

    return { Modules, FunctionMask };
}

function ApplyFormatBits(Modules: Uint8Array, Size: number, Level: QrErrorLevel, Mask: number): void {
    const Bits = FormatBits(Level, Mask);
    const Set = (Row: number, Col: number, Dark: boolean): void => {
        Modules[Row * Size + Col] = Dark ? 1 : 0;
    };
    // 垂直条（bit 0 在顶部 (0, 8)，bit 14 在底部 (Size-1, 8)）
    for (let Index = 0; Index < 15; Index++) {
        const Dark = ((Bits >>> Index) & 1) !== 0;
        if (Index < 6) Set(Index, 8, Dark);
        else if (Index < 8) Set(Index + 1, 8, Dark);
        else Set(Size - 15 + Index, 8, Dark);
    }
    // 水平条（bit 0 在最右 (8, Size-1)，bit 14 在最左 (8, 0)）
    for (let Index = 0; Index < 15; Index++) {
        const Dark = ((Bits >>> Index) & 1) !== 0;
        if (Index < 8) Set(8, Size - 1 - Index, Dark);
        else if (Index === 8) Set(8, 7, Dark);
        else Set(8, 14 - Index, Dark);
    }
    Set(Size - 8, 8, true);
}

function PenaltyScore(Modules: Uint8Array, Size: number): number {
    let Penalty = 0;
    const At = (Row: number, Col: number): number => Modules[Row * Size + Col]!;

    // 规则 1：同行/列连续同色
    for (let Row = 0; Row < Size; Row++) {
        let RunColor = At(Row, 0);
        let RunLen = 1;
        for (let Col = 1; Col < Size; Col++) {
            const Current = At(Row, Col);
            if (Current === RunColor) {
                RunLen++;
                if (RunLen === 5) Penalty += 3;
                else if (RunLen > 5) Penalty += 1;
            } else {
                RunColor = Current;
                RunLen = 1;
            }
        }
    }
    for (let Col = 0; Col < Size; Col++) {
        let RunColor = At(0, Col);
        let RunLen = 1;
        for (let Row = 1; Row < Size; Row++) {
            const Current = At(Row, Col);
            if (Current === RunColor) {
                RunLen++;
                if (RunLen === 5) Penalty += 3;
                else if (RunLen > 5) Penalty += 1;
            } else {
                RunColor = Current;
                RunLen = 1;
            }
        }
    }

    // 规则 2：2x2 同色块
    for (let Row = 0; Row < Size - 1; Row++) {
        for (let Col = 0; Col < Size - 1; Col++) {
            const Color = At(Row, Col);
            if (Color === At(Row, Col + 1) && Color === At(Row + 1, Col) && Color === At(Row + 1, Col + 1)) {
                Penalty += 3;
            }
        }
    }

    // 规则 4：暗模块比例偏移
    let DarkCount = 0;
    for (let Index = 0; Index < Modules.length; Index++) DarkCount += Modules[Index]!;
    const Deviation = Math.floor(Math.abs((DarkCount * 20) / Modules.length - 10));
    Penalty += Deviation * 10;
    return Penalty;
}

/**
 * @brief 将 UTF-8 文本编码为标准 QR 二维码方阵。
 * @param Text 待编码文本。
 * @param PreferredLevel 首选纠错等级，默认 M（超出 M 容量时自动回退到 L）。
 * @return 包含版本号、边长和按行展开布尔模块表的矩阵对象。
 */
export function EncodeQrMatrix(Text: string, PreferredLevel: QrErrorLevel = 'M'): QrMatrix {
    const Bytes = new TextEncoder().encode(Text);
    let Level: QrErrorLevel = PreferredLevel;
    let Selected: Readonly<{ Version: number; Spec: EccSpec }>;
    try {
        Selected = SelectVersion(Bytes.length, Level);
    } catch {
        Level = 'L';
        Selected = SelectVersion(Bytes.length, Level);
    }

    const { Version, Spec } = Selected;
    const Size = Version * 4 + 17;
    const Codewords = BuildCodewords(Bytes, Version, Spec);
    const { Modules: BaseModules, FunctionMask } = SetupFunctionPatterns(Size, Version);

    // 蛇形放置数据比特
    let BitIndex = 0;
    const TotalBits = Codewords.length * 8;
    let Upward = true;
    for (let Right = Size - 1; Right >= 1; Right -= 2) {
        if (Right === 6) Right = 5;
        for (let Step = 0; Step < Size; Step++) {
            const Row = Upward ? Size - 1 - Step : Step;
            for (let Offset = 0; Offset < 2; Offset++) {
                const Col = Right - Offset;
                const Cell = Row * Size + Col;
                if (FunctionMask[Cell]) continue;
                let Dark = false;
                if (BitIndex < TotalBits) {
                    Dark = ((Codewords[BitIndex >>> 3]! >>> (7 - (BitIndex & 7))) & 1) !== 0;
                    BitIndex++;
                }
                BaseModules[Cell] = Dark ? 1 : 0;
            }
        }
        Upward = !Upward;
    }

    let BestMask = 0;
    let BestPenalty = Number.POSITIVE_INFINITY;
    let BestModules = BaseModules;

    for (let Mask = 0; Mask < 8; Mask++) {
        const Trial = new Uint8Array(BaseModules);
        for (let Row = 0; Row < Size; Row++) {
            for (let Col = 0; Col < Size; Col++) {
                const Cell = Row * Size + Col;
                if (!FunctionMask[Cell] && MaskBit(Mask, Row, Col)) {
                    Trial[Cell] = Trial[Cell]! ^ 1;
                }
            }
        }
        ApplyFormatBits(Trial, Size, Level, Mask);
        const Score = PenaltyScore(Trial, Size);
        if (Score < BestPenalty) {
            BestPenalty = Score;
            BestMask = Mask;
            BestModules = Trial;
        }
    }

    void BestMask;
    return {
        Version,
        Size,
        Modules: Array.from(BestModules, Bit => Bit === 1),
    };
}

/**
 * @brief 将二维码矩阵合并为单条无锯齿 SVG 路径字符串。
 * @param Matrix 二维码矩阵。
 * @param QuietZone 四周留白模块数，默认 4。
 * @return SVG path d 属性值及总视口边长。
 */
export function QrToSvgGeometry(Matrix: QrMatrix, QuietZone = 4): Readonly<{ ViewSize: number; Path: string }> {
    const Segments: string[] = [];
    for (let Row = 0; Row < Matrix.Size; Row++) {
        let Col = 0;
        while (Col < Matrix.Size) {
            if (!Matrix.Modules[Row * Matrix.Size + Col]) {
                Col++;
                continue;
            }
            let Run = 1;
            while (Col + Run < Matrix.Size && Matrix.Modules[Row * Matrix.Size + Col + Run]) {
                Run++;
            }
            Segments.push(`M${Col + QuietZone} ${Row + QuietZone}h${Run}v1h-${Run}z`);
            Col += Run;
        }
    }
    return {
        ViewSize: Matrix.Size + QuietZone * 2,
        Path: Segments.join(''),
    };
}
