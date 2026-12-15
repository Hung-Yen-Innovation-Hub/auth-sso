package dev.authsso.service;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.WriterException;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;
import java.util.Map;

public final class QrCodes {
  private QrCodes() {}

  /** An inline SVG of the QR code (no image libraries, no external request). */
  public static String svg(String text) {
    try {
      BitMatrix m = new QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0,
          Map.of(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M, EncodeHintType.MARGIN, 2));
      int w = m.getWidth(), h = m.getHeight();
      StringBuilder sb = new StringBuilder();
      sb.append("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 ").append(w).append(' ').append(h)
          .append("\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR code\"><rect width=\"100%\" height=\"100%\" fill=\"#fff\"/><path fill=\"#000\" d=\"");
      for (int y = 0; y < h; y++) {
        for (int x = 0; x < w; x++) {
          if (m.get(x, y)) sb.append('M').append(x).append(' ').append(y).append("h1v1h-1z");
        }
      }
      return sb.append("\"/></svg>").toString();
    } catch (WriterException e) {
      throw new IllegalStateException(e);
    }
  }
}
