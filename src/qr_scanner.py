import cv2
import numpy as np
from pyzbar.pyzbar import decode
from url_analyzer import analyze_url


scanned_results = {}

camera = cv2.VideoCapture(0)

if not camera.isOpened():
    print("Error: Your camera is not open")
    exit()

print("QR Scanner Started! Press 'q' to quit")

while True:
    success, frame = camera.read()  # Fixed typo here

    if not success:
        print("Failed to read camera")
        break

    qr_codes = decode(frame)
    
    for qr in qr_codes:
        qr_data = qr.data.decode('utf-8')
        
        # Default color for non-URL items (Yellow)
        color = (0, 255, 255) 

        if qr_data.startswith("http://") or qr_data.startswith("https://"):
            
            # If we have NOT scanned this URL before, analyze it
            if qr_data not in scanned_results:
                verdict, score, reasons = analyze_url(qr_data)
                
                # Determine color based on verdict
                if verdict == "Safe":
                    res_color = (0, 255, 0)      # Green
                elif verdict == "Suspicious":
                    res_color = (0, 165, 255)    # Orange
                else:
                    res_color = (0, 0, 255)      # Red
                
                # Save result so we don't re-analyze every frame
                scanned_results[qr_data] = res_color
            
            # Retrieve the color from memory
            color = scanned_results[qr_data]

        else:
            # Handle non-URL QR codes
            if qr_data not in scanned_results:
                print(f"\nFound QR Code (Not a link): {qr_data}")
                scanned_results[qr_data] = (0, 255, 255) # Yellow

        # Draw the box and text
        points = qr.polygon
        if points:
            # Convert points for OpenCV
            pts = np.array(points, np.int32)
            pts = pts.reshape((-1, 1, 2))
            
            # Draw box
            cv2.polylines(frame, [pts], True, color, 3)

           
            cv2.putText(frame, qr_data, (qr.rect.left, qr.rect.top - 10),
                        cv2.FONT_HERSHEY_SIMPLEX, 0.5, color, 2)

    cv2.imshow("QR scanner", frame)

    if cv2.waitKey(1) & 0xFF == ord('q'):
        break

camera.release()
cv2.destroyAllWindows()
print("Scanner closed")