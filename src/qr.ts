import qrcode from "qrcode-generator";

/** Encode the ASCII share URL locally using QR Code Model 2, with level M correction. */
export function generateQrSvg(url: string): string {
  const code = qrcode(0, "M");
  code.addData(url, "Byte");
  code.make();

  const border = 4;
  const modules = code.getModuleCount();
  const dimension = modules + 2 * border;
  const darkModules: string[] = [];
  for (let row = 0; row < modules; row++) {
    for (let col = 0; col < modules; col++) {
      if (code.isDark(row, col)) darkModules.push(`M${col + border} ${row + border}h1v1h-1z`);
    }
  }

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dimension} ${dimension}" width="320" height="320" role="img" aria-labelledby="qr-svg-title" shape-rendering="crispEdges" style="max-width:100%;height:auto">
    <title id="qr-svg-title">QR code encoding the share URL for this public key</title>
    <rect width="${dimension}" height="${dimension}" fill="white"/>
    <path d="${darkModules.join("")}" fill="black"/>
  </svg>`;
}
