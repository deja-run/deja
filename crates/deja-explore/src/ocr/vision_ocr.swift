// Reads one image from stdin and prints the text that Apple Vision finds in it as JSON. Everything runs
// on this machine: the helper opens no file and no connection.
//
// Boxes are fractions of the image with the origin at the BOTTOM left, exactly as Vision reports them.

import CoreGraphics
import Foundation
import ImageIO
import Vision

struct Line: Encodable {
    let text: String
    let confidence: Double
    let x: Double
    let y: Double
    let width: Double
    let height: Double
}

struct Output: Encodable {
    let width: Int
    let height: Int
    let lines: [Line]
}

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

let input = FileHandle.standardInput.readDataToEndOfFile()
guard let source = CGImageSourceCreateWithData(input as CFData, nil),
    let image = CGImageSourceCreateImageAtIndex(source, 0, nil)
else {
    fail("the screenshot is not a readable image")
}

let request = VNRecognizeTextRequest()
request.recognitionLevel = .accurate
// Labels are names, not sentences: report what is there, not what a dictionary expects.
request.usesLanguageCorrection = false
if #available(macOS 13.0, *) {
    request.automaticallyDetectsLanguage = true
}

do {
    try VNImageRequestHandler(cgImage: image, options: [:]).perform([request])
} catch {
    fail("Vision could not read the screenshot")
}

let lines: [Line] = (request.results ?? []).compactMap { observation in
    guard let best = observation.topCandidates(1).first else { return nil }
    let box = observation.boundingBox
    return Line(
        text: best.string,
        confidence: Double(best.confidence),
        x: Double(box.origin.x),
        y: Double(box.origin.y),
        width: Double(box.size.width),
        height: Double(box.size.height)
    )
}

do {
    let output = Output(width: image.width, height: image.height, lines: lines)
    FileHandle.standardOutput.write(try JSONEncoder().encode(output))
} catch {
    fail("the result could not be written")
}
