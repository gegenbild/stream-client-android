package com.limelight.ui;

import android.content.Context;
import android.util.AttributeSet;
import android.view.SurfaceView;
import java.util.function.Consumer;

/** Fits the negotiated video dimensions inside the local presentation area. */
public final class StreamView extends SurfaceView {
    private double desiredAspectRatio;
    private Consumer<Boolean> pointerCaptureChangeListener;

    public StreamView(Context context) {
        super(context);
    }

    public StreamView(Context context, AttributeSet attrs) {
        super(context, attrs);
    }

    public void setPointerCaptureChangeListener(Consumer<Boolean> listener) {
        pointerCaptureChangeListener = listener;
    }

    @Override
    public void onPointerCaptureChange(boolean hasCapture) {
        super.onPointerCaptureChange(hasCapture);
        if (pointerCaptureChangeListener != null) {
            pointerCaptureChangeListener.accept(hasCapture);
        }
    }

    public void setDesiredAspectRatio(double aspectRatio) {
        if (Double.isNaN(aspectRatio) || Double.isInfinite(aspectRatio) || aspectRatio < 0) {
            throw new IllegalArgumentException("aspectRatio must be finite and nonnegative");
        }
        if (desiredAspectRatio != aspectRatio) {
            desiredAspectRatio = aspectRatio;
            requestLayout();
        }
    }

    @Override
    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
        if (desiredAspectRatio == 0) {
            super.onMeasure(widthMeasureSpec, heightMeasureSpec);
            return;
        }

        int width = MeasureSpec.getSize(widthMeasureSpec);
        int height = MeasureSpec.getSize(heightMeasureSpec);
        if (width > height * desiredAspectRatio) {
            width = (int) (height * desiredAspectRatio);
        } else {
            height = (int) (width / desiredAspectRatio);
        }
        setMeasuredDimension(width, height);
    }
}
