cd "$HOME/Downloads/protectli-firmware-updater-1.1.62"

echo "810c434bd0ce4018cd1dda3c591ddf67764b2a7929557742cd0f30dab7cf38dc  images/vp6650_ADZ6L514.bin" \
  | sha256sum --check --strict \
  && echo "SUCCESS: Official VP6650 AMI 1.80 firmware validated"
