{ config, lib, pkgs, ... }:
{
  android = {
    enable = true;
    platforms.version = [ "36" ];
    buildTools.version = [ "36.0.0" ];
    ndk.version = [ "28.2.13676358" ];
    abis = [ "arm64-v8a" ];
    android-studio.enable = false;
    emulator.enable = false;
    systemImages.enable = false;
    googleAPIs.enable = false;
    googleTVAddOns.enable = false;
    extras = [ ];
  };

  languages.rust = {
    enable = true;
    channel = "stable";
    targets = [ "aarch64-linux-android" ];
  };

  languages.javascript = {
    enable = true;
    package = pkgs.nodejs_24;
  };

  languages.java = {
    enable = true;
    jdk.package = pkgs.jdk17;
  };

  env.NDK_HOME = config.env.ANDROID_NDK_ROOT;

  enterShell = ''
    export LD_LIBRARY_PATH="${lib.makeLibraryPath [ pkgs.xz ]}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  '';
}
