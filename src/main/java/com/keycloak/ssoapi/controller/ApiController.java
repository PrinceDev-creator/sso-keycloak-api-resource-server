package com.keycloak.ssoapi.controller;


import lombok.extern.flogger.Flogger;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api")
@Slf4j
public class ApiController {

    @GetMapping("/me")
    public Map<String, Object> me(JwtAuthenticationToken jwt){

        Map<String, Object> profile = Map.of(
                "user", jwt.getName(),
                "authorities", jwt.getAuthorities()
        );

        log.info("profile: "+ profile);

        return profile;

    }

    @GetMapping("/admin/secret")
    public String secret(){
        return "Top secret for admin";
    }




}
